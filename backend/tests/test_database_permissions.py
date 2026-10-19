"""Creation permissions must protect database data before SQLite writes it."""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from sudo_mirror import database


def test_database_file_exists_empty_before_sqlite_initialization(tmp_path, monkeypatch):
    path = tmp_path / "nested" / "state.sqlite3"
    original_connect = database.connect
    observed = []

    @contextmanager
    def inspect_first_open(path, *, readonly=False):
        observed.append(path.read_bytes())
        with original_connect(path, readonly=readonly) as connection:
            yield connection

    monkeypatch.setattr(database, "connect", inspect_first_open)
    database.initialize(path)
    assert observed == [b""]
    assert database.ready(path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions and umask")
@pytest.mark.parametrize(("umask", "expected_mode"), [(0, 0o640), (0o022, 0o640), (0o077, 0o600)])
def test_new_database_and_live_sidecars_are_private(tmp_path, umask, expected_mode):
    # Keep process-global umask changes isolated from the test runner and threads.
    script = """
import os
from pathlib import Path
import stat
import sys
from sudo_mirror.database import connect, initialize

path = Path(sys.argv[1])
original_umask = os.umask(int(sys.argv[2]))
initialize(path)
observed_umask = os.umask(original_umask)
assert observed_umask == int(sys.argv[2]), 'initialization changed process umask'
with connect(path) as connection:
    connection.execute("UPDATE packages SET health = 'degraded' WHERE id = 'debian-13-amd64'")
    connection.commit()
    for file in (path, Path(str(path) + '-wal'), Path(str(path) + '-shm')):
        assert stat.S_IMODE(file.stat().st_mode) == int(sys.argv[3]), file.name
    assert connection.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
"""
    environment = os.environ.copy()
    source = str(Path(database.__file__).resolve().parents[1])
    environment["PYTHONPATH"] = os.pathsep.join(
        item for item in (source, environment.get("PYTHONPATH")) if item
    )
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            script,
            str(tmp_path / "state.sqlite3"),
            str(umask),
            str(expected_mode),
        ],
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_existing_database_inode_and_data_are_preserved(tmp_path):
    path = tmp_path / "state.sqlite3"
    database.initialize(path)
    with database.transaction(path) as connection:
        connection.execute("UPDATE packages SET health = 'degraded' WHERE id = 'debian-13-amd64'")
    before = path.stat()
    database.initialize(path)
    after = path.stat()
    assert (after.st_dev, after.st_ino, after.st_mode) == (
        before.st_dev,
        before.st_ino,
        before.st_mode,
    )
    with database.connect(path, readonly=True) as connection:
        assert (
            connection.execute("SELECT health FROM packages WHERE id='debian-13-amd64'").fetchone()[
                0
            ]
            == "degraded"
        )


def test_another_initializer_winning_creation_keeps_its_data(tmp_path, monkeypatch):
    path = tmp_path / "state.sqlite3"
    original_open = os.open

    def concurrent_creator(filename, flags, mode=0o777, **kwargs):
        # Another initializer completes immediately before our exclusive create.
        monkeypatch.setattr(database.os, "open", original_open)
        database.initialize(path)
        with database.transaction(path) as connection:
            connection.execute(
                "UPDATE packages SET health = 'degraded' WHERE id = 'debian-13-amd64'"
            )
        return original_open(filename, flags, mode, **kwargs)

    monkeypatch.setattr(database.os, "open", concurrent_creator)
    database.initialize(path)
    with database.connect(path, readonly=True) as connection:
        assert (
            connection.execute("SELECT health FROM packages WHERE id='debian-13-amd64'").fetchone()[
                0
            ]
            == "degraded"
        )


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644])
def test_existing_permissions_are_not_silently_changed(tmp_path, mode):
    path = tmp_path / "state.sqlite3"
    database.initialize(path)
    path.chmod(mode)
    database.initialize(path)
    assert path.stat().st_mode & 0o777 == mode


def test_unsupported_existing_database_is_not_truncated(tmp_path):
    path = tmp_path / "state.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA user_version = 99")
        connection.execute("CREATE TABLE evidence (value TEXT)")
        connection.execute("INSERT INTO evidence VALUES ('preserve me')")
    before = path.read_bytes()
    with pytest.raises(RuntimeError, match="Unsupported database schema version"):
        database.initialize(path)
    assert path.read_bytes() == before


def test_file_creation_failure_does_not_fall_back_to_sqlite(tmp_path, monkeypatch):
    path = tmp_path / "state.sqlite3"

    def fail_creation(*args, **kwargs):
        raise PermissionError("private database creation refused")

    monkeypatch.setattr(database.os, "open", fail_creation)
    with pytest.raises(PermissionError, match="private database creation refused"):
        database.initialize(path)
    assert not path.exists()
