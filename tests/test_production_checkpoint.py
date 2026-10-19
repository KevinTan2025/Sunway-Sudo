"""Production-only checkpoint identity, bounded archives and real cryptographic negatives."""

import base64
from contextlib import contextmanager
from copy import deepcopy
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend/src"))
spec = importlib.util.spec_from_file_location(
    "production_checkpoint", ROOT / "scripts/production_checkpoint.py"
)
checkpoint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checkpoint)
deps = checkpoint.dependencies()

from sudo_mirror.database import initialize

COMMIT = "a" * 40
SOURCE_COMMIT = "b" * 40
TRANSACTION = "c" * 32


@pytest.fixture
def contents(tmp_path):
    db = tmp_path / "state.sqlite3"
    initialize(db)
    storage = deps.production_storage
    journal = {
        "format": 1,
        "phase": "committed",
        "transaction": TRANSACTION,
        "source_commit": SOURCE_COMMIT,
        "budget": storage.BUDGET,
        "old": {
            name: {"image": item["old_image"], "bytes": item["old_bytes"], "uuid": item["old_uuid"]}
            for name, item in storage.VOLUMES.items()
        },
        "new": {
            name: {
                "image": storage.new_image_path(name, TRANSACTION),
                "bytes": storage.BUDGET[name + "_bytes"],
            }
            for name in storage.VOLUMES
        },
        "configs": {name: None for name in storage.CONFIG_PATHS},
    }
    source = {
        "format": 1,
        "commit": SOURCE_COMMIT,
        "files": {name: "d" * 64 for name in checkpoint.SOURCE_FILES},
    }
    source_bytes = json.dumps(source).encode()
    proof = {
        "nonce": TRANSACTION,
        "origin": "89.23.82.43",
        "origin_ipv6": "2a0f:1cc6:bab1::43",
        "observed_at": 101,
        "public_root_key_auth_denied": True,
        "public_admin_port_closed": True,
        "public_ipv6_root_key_auth_denied": True,
        "public_ipv6_admin_port_closed": True,
    }
    evidence = {
        "profile": "production",
        "commit": COMMIT,
        "source_commit": SOURCE_COMMIT,
        "source_manifest_sha256": checkpoint.digest(source_bytes),
        "identity": {
            "public_ipv4": "89.23.82.43",
            "iso_uuid": "6ed79e36-f568-4a0d-afe7-dbab869b144f",
        },
        "storage": {"transaction": TRANSACTION},
    }
    return {
        "state.sqlite3": db.read_bytes(),
        "app.env": deps.production_platform.environment(),
        "iso.toml": (ROOT / "deploy/iso-production.toml").read_bytes(),
        "iso-reconcile.service": (ROOT / "deploy/sudo-iso-reconcile.service").read_bytes(),
        "iso-reconcile.timer": (ROOT / "deploy/sudo-iso-reconcile.timer").read_bytes(),
        "operator-auth": b"kevin:$2y$12$" + b"A" * 53 + b"\n",
        "grafana-admin-password": b"fixture-admin-password-long",
        "grafana-secret-key": b"fixture-secret-key-long",
        "management-wireguard": deps.production_management_vpn.server_config(
            base64.b64encode(b"A" * 32).decode(), base64.b64encode(b"B" * 32).decode()
        ).encode(),
        "management-ssh": deps.production_management_vpn.ssh_policy().encode(),
        "ssh-main": b"Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n",
        "management-confirmed.json": json.dumps(
            {
                "profile": "production",
                "commit": SOURCE_COMMIT,
                "nonce": TRANSACTION,
                "started": 100,
                "external_boundary": proof,
            }
        ).encode(),
        "storage-state.json": json.dumps(journal).encode(),
        "platform-state.json": json.dumps(
            {
                "profile": "production",
                "source_commit": SOURCE_COMMIT,
                "state": "configured",
                "files": {},
            }
        ).encode(),
        "release-manifest.json": json.dumps({"format": 1, "commit": COMMIT, "files": {}}).encode(),
        "release.env": ("SUDO_COMMIT=" + COMMIT + "\n").encode(),
        "source-manifest.json": source_bytes,
        "checkpoint-evidence.json": json.dumps(evidence).encode(),
    }


@pytest.fixture
def archive_file(tmp_path, contents):
    path = tmp_path / "bundle.tar"
    path.write_bytes(checkpoint.archive(contents, COMMIT))
    return path


def rewrite(path, modify):
    with tarfile.open(path) as original:
        entries = [(item, original.extractfile(item).read()) for item in original]
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as output:
        for item, content in entries:
            item, content = modify(item, content)
            output.addfile(item, io.BytesIO(content) if item.isreg() else None)


def test_roundtrip_keeps_production_identity_and_private_entries(archive_file, contents):
    manifest, found = checkpoint.validate_archive(archive_file, COMMIT)
    assert found == contents
    assert manifest["profile"] == "production"
    assert manifest["source_commit"] == SOURCE_COMMIT
    assert manifest["schema_version"] == 5
    assert len(found) == 18
    assert set(found) == checkpoint.NAMES


@pytest.mark.parametrize(
    "filename,old,new",
    [
        ("app.env", b"production", b"development"),
        ("app.env", b"https://sudo.kevin.moe", b"https://dev.sudo.kevin.moe"),
        ("iso.toml", b"53687091200", b"0"),
        ("management-wireguard", b"10.204.44.1", b"10.204.43.1"),
        ("management-wireguard", b"51844", b"51843"),
        ("management-ssh", b"PasswordAuthentication no", b"PasswordAuthentication yes"),
        ("operator-auth", b"$12$", b"$05$"),
        ("storage-state.json", b'"committed"', b'"rolled_back"'),
        ("platform-state.json", b'"configured"', b'"prepared"'),
        (
            "management-confirmed.json",
            b'"public_ipv6_admin_port_closed": true',
            b'"public_ipv6_admin_port_closed": false',
        ),
    ],
)
def test_export_rejects_dev_or_changed_production_policy(contents, filename, old, new):
    assert old in contents[filename]
    contents[filename] = contents[filename].replace(old, new)
    with pytest.raises(
        (checkpoint.CheckpointError, deps.production_management_vpn.ManagementError)
    ):
        checkpoint.archive(contents, COMMIT)


@pytest.mark.parametrize("change", ["path", "link", "tamper", "profile", "source"])
def test_archive_rejects_unsafe_members_and_manifest_changes(archive_file, change):
    def modify(item, content):
        if item.name == "operator-auth":
            if change == "path":
                item.name = "../operator-auth"
            elif change == "link":
                item.type = tarfile.SYMTYPE
                item.linkname = "/etc/shadow"
                item.size = 0
            elif change == "tamper":
                content = b"X" + content[1:]
        if item.name == "manifest.json" and change in {"profile", "source"}:
            value = json.loads(content)
            value["profile" if change == "profile" else "source_commit"] = (
                "ci-reduced" if change == "profile" else "e" * 40
            )
            content = json.dumps(value).encode()
            item.size = len(content)
        return item, content

    rewrite(archive_file, modify)
    with pytest.raises(checkpoint.CheckpointError):
        checkpoint.validate_archive(archive_file, COMMIT)


def test_wrong_application_version_rejected(archive_file):
    with pytest.raises(checkpoint.CheckpointError, match="manifest_identity"):
        checkpoint.validate_archive(archive_file, "e" * 40)


def test_database_size_bound_before_archive_allocation(contents, monkeypatch):
    monkeypatch.setattr(checkpoint, "DATABASE_LIMIT", 10)
    with pytest.raises(checkpoint.CheckpointError, match="entry_size"):
        checkpoint.archive(contents, COMMIT)


def test_source_manifest_cannot_omit_imported_modules_or_add_arbitrary_paths(contents):
    value = json.loads(contents["source-manifest.json"])
    value["files"]["../../unexpected"] = value["files"].pop("scripts/recovery_bundle.py")
    with pytest.raises(checkpoint.CheckpointError, match="source_inventory"):
        checkpoint.validate_source_manifest(json.dumps(value).encode())


def test_bounded_read_rejects_hardlinks(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"private")
    os.link(source, tmp_path / "hardlink")
    with pytest.raises(checkpoint.CheckpointError, match="unsafe"):
        checkpoint.bounded_read(source, 100)


@pytest.mark.skipif(os.name != "posix", reason="POSIX SQLite permissions")
def test_online_snapshot_includes_committed_wal_without_stopping_writer(tmp_path):
    source = tmp_path / "state.sqlite3"
    initialize(source)
    source.chmod(0o640)
    with sqlite3.connect(source) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("CREATE TABLE checkpoint_test(value TEXT)")
        writer.execute("INSERT INTO checkpoint_test VALUES('committed WAL')")
        writer.commit()
        assert Path(str(source) + "-wal").exists()
        destination = tmp_path / "snapshot.sqlite3"
        checkpoint.online_snapshot(source, destination, owner_uid=os.getuid())
        writer.execute("INSERT INTO checkpoint_test VALUES('after snapshot')")
        writer.commit()
    with sqlite3.connect(destination) as copied:
        assert copied.execute("SELECT value FROM checkpoint_test").fetchall() == [
            ("committed WAL",)
        ]


@pytest.mark.skipif(os.name != "posix", reason="POSIX file identity")
def test_online_snapshot_rejects_replaced_database(tmp_path, monkeypatch):
    source = tmp_path / "state.sqlite3"
    initialize(source)
    source.chmod(0o640)
    original = checkpoint.dependencies
    actual = original()
    actual_validate = actual.recovery_bundle.validate_database
    calls = []
    # Replacement is introduced between the two source lstat checks.
    original_lstat = Path.lstat

    def changed(path):
        value = original_lstat(path)
        if path == source:
            calls.append(1)
            if len(calls) == 2:
                return SimpleNamespace(
                    st_dev=value.st_dev,
                    st_ino=value.st_ino + 1,
                    st_uid=value.st_uid,
                    st_mode=value.st_mode,
                    st_nlink=value.st_nlink,
                )
        return value

    monkeypatch.setattr(Path, "lstat", changed)
    with pytest.raises(checkpoint.CheckpointError, match="identity_changed"):
        checkpoint.online_snapshot(source, tmp_path / "snapshot", owner_uid=os.getuid())
    assert actual.recovery_bundle.validate_database is actual_validate


def test_lock_order_includes_shared_migration_before_management():
    events = []

    @contextmanager
    def lock(name):
        events.append("enter:" + name)
        yield
        events.append("exit:" + name)

    fake = SimpleNamespace(
        production_storage=SimpleNamespace(
            migration_lock=lambda: lock("deploy-runtime-data"),
            shared_lock=lambda path: (
                lock("management")
                if path.name == "transaction.lock"
                else pytest.fail("wrong management inode")
            ),
        ),
        production_management_vpn=SimpleNamespace(STATE=Path("management-state")),
    )
    with checkpoint.checkpoint_locks(fake):
        events.append("body")
    assert events == [
        "enter:deploy-runtime-data",
        "enter:management",
        "body",
        "exit:management",
        "exit:deploy-runtime-data",
    ]


def test_source_identity_failure_precedes_host_or_lock_operations(tmp_path, monkeypatch):
    monkeypatch.setattr(checkpoint, "root_required", lambda: None)
    monkeypatch.setattr(
        checkpoint,
        "verify_source",
        lambda *args: (_ for _ in ()).throw(
            checkpoint.CheckpointError("source_file_digest_mismatch")
        ),
    )
    monkeypatch.setattr(
        checkpoint, "dependencies", lambda: pytest.fail("must not import unchecked dependencies")
    )
    with pytest.raises(checkpoint.CheckpointError, match="source_file"):
        checkpoint.export_checkpoint(
            COMMIT, tmp_path / "manifest", "a" * 64, "age1" + "a" * 58, tmp_path / "backup.age"
        )


def test_wrong_ciphertext_digest_precedes_identity_read_or_age(tmp_path):
    encrypted = tmp_path / "input.age"
    encrypted.write_bytes(b"bad ciphertext")
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    with pytest.raises(checkpoint.CheckpointError, match="ciphertext_digest"):
        checkpoint.decrypt_and_validate(
            encrypted, tmp_path / "missing-identity", work, "0" * 64, COMMIT
        )


def test_cli_never_echoes_external_exception_or_secret(monkeypatch, capsys):
    monkeypatch.setattr(
        checkpoint,
        "verify_checkpoint",
        lambda *args: (_ for _ in ()).throw(ValueError("SECRET key and SQL")),
    )
    assert (
        checkpoint.main(
            [
                "verify",
                "--bundle",
                "input",
                "--identity",
                "identity",
                "--output-dir",
                "new",
                "--expected-sha256",
                "a" * 64,
                "--expected-commit",
                COMMIT,
            ]
        )
        == 1
    )
    result = capsys.readouterr().out
    assert "SECRET" not in result and "SQL" not in result
    assert json.loads(result)["reason"] == "checkpoint_operation_failed"


def test_atomic_ciphertext_late_collision_preserves_existing(tmp_path, monkeypatch):
    monkeypatch.setattr(checkpoint, "directories", lambda *args, **kwargs: None)
    monkeypatch.setattr(checkpoint, "sync_directory", lambda *args: None)
    target = tmp_path / "backup.age"
    target.write_bytes(b"existing checkpoint")
    with pytest.raises(FileExistsError):
        checkpoint.publish_ciphertext(target, b"new checkpoint")
    assert target.read_bytes() == b"existing checkpoint"
    assert not list(tmp_path.glob(".checkpoint-publish-*"))


def test_real_age_roundtrip_wrong_key_and_tamper(archive_file, tmp_path):
    binary = os.environ.get("SUDO_TEST_AGE") or shutil.which("age")
    keygen = os.environ.get("SUDO_TEST_AGE_KEYGEN") or shutil.which("age-keygen")
    if not binary or not keygen:
        pytest.skip("age and age-keygen required")
    identity = tmp_path / "identity"
    subprocess.run([keygen, "-o", str(identity)], check=True, capture_output=True)
    public = subprocess.run(
        [keygen, "-y", str(identity)], check=True, capture_output=True, text=True
    ).stdout.strip()
    encrypted = tmp_path / "backup.age"
    deps.recovery_bundle.age_transform(archive_file, encrypted, recipient=public, binary=binary)
    checksum = checkpoint.digest(encrypted.read_bytes())
    assert b"fixture-secret" not in encrypted.read_bytes()
    work = tmp_path / "private-work"
    work.mkdir(mode=0o700)
    manifest, found = checkpoint.decrypt_and_validate(
        encrypted, identity, work, checksum, COMMIT, age_binary=binary, deps=deps
    )
    assert manifest["profile"] == "production" and found["state.sqlite3"]
    assert list(work.iterdir()) == []
    wrong = tmp_path / "wrong"
    subprocess.run([keygen, "-o", str(wrong)], check=True, capture_output=True)
    with pytest.raises(deps.recovery_bundle.RecoveryError, match="age_operation_failed"):
        checkpoint.decrypt_and_validate(
            encrypted, wrong, work, checksum, COMMIT, age_binary=binary, deps=deps
        )
    assert list(work.iterdir()) == []
    raw = bytearray(encrypted.read_bytes())
    raw[-10] ^= 1
    encrypted.write_bytes(raw)
    with pytest.raises(deps.recovery_bundle.RecoveryError, match="age_operation_failed"):
        checkpoint.decrypt_and_validate(
            encrypted, identity, work, checkpoint.digest(raw), COMMIT, age_binary=binary, deps=deps
        )
    assert list(work.iterdir()) == []


def test_production_environment_accepts_only_exact_unique_values_in_any_order(contents):
    contents["app.env"] = b"\n".join(reversed(contents["app.env"].splitlines())) + b"\n"
    checkpoint.validate_configuration(contents, COMMIT)
    contents["app.env"] += b"SUDO_ENVIRONMENT=production\n"
    with pytest.raises(checkpoint.CheckpointError, match="invalid_environment_entry"):
        checkpoint.validate_configuration(contents, COMMIT)


@pytest.mark.parametrize("line", [b"SUDO_EXTRA=1\n", b"export SUDO_ENVIRONMENT=production\n"])
def test_production_environment_rejects_unknown_or_shell_syntax(contents, line):
    contents["app.env"] += line
    with pytest.raises(checkpoint.CheckpointError):
        checkpoint.validate_configuration(contents, COMMIT)


@pytest.mark.parametrize("name", ["iso-reconcile.service", "iso-reconcile.timer"])
def test_daily_unit_drift_rejected(contents, name):
    contents[name] += b"\n# unreviewed override\n"
    with pytest.raises(checkpoint.CheckpointError, match="daily_unit"):
        checkpoint.validate_configuration(contents, COMMIT)


@pytest.mark.parametrize(
    "value",
    [
        b"# Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n",
        b"PermitRootLogin yes\nInclude /etc/ssh/sshd_config.d/*.conf\n",
        b"Include=/etc/ssh/sshd_config.d/*.conf\n",
        b"Include /etc/ssh/sshd_config.d/*.conf\n\x00",
        b"Include /etc/ssh/sshd_config.d/*.conf\n\xff",
    ],
)
def test_main_ssh_requires_early_valid_include(contents, value):
    contents["ssh-main"] = value
    with pytest.raises(checkpoint.CheckpointError, match="ssh_main"):
        checkpoint.validate_configuration(contents, COMMIT)


def test_main_ssh_allows_leading_comments_and_preserves_original_bytes(contents, tmp_path):
    original = b"\n  # provider baseline\n\t\n  " + contents["ssh-main"]
    contents["ssh-main"] = original
    path = tmp_path / "archive.tar"
    path.write_bytes(checkpoint.archive(contents, COMMIT))
    _, extracted = checkpoint.validate_archive(path, COMMIT)
    assert extracted["ssh-main"] == original


def test_database_validation_is_hard_time_bounded(tmp_path, monkeypatch):
    db = tmp_path / "state.sqlite3"
    initialize(db)

    def timed_out(arguments, **kwargs):
        assert kwargs["timeout"] == checkpoint.SQLITE_TIMEOUT
        assert arguments[1:3] == ["-I", "-c"]
        raise subprocess.TimeoutExpired(arguments, kwargs["timeout"])

    monkeypatch.setattr(checkpoint.subprocess, "run", timed_out)
    with pytest.raises(checkpoint.CheckpointError, match="database_validation_deadline"):
        checkpoint.validate_database_bounded(db)


def test_database_validation_rejects_wrong_schema(tmp_path):
    db = tmp_path / "wrong.sqlite3"
    initialize(db)
    with sqlite3.connect(db) as connection:
        connection.execute("PRAGMA user_version=999")
    with pytest.raises(checkpoint.CheckpointError, match="database_validation_failed"):
        checkpoint.validate_database_bounded(db)


def test_database_validation_terminates_a_real_overdue_subprocess(tmp_path, monkeypatch):
    db = tmp_path / "state.sqlite3"
    initialize(db)
    monkeypatch.setattr(checkpoint, "SQLITE_VERIFY", "import time; time.sleep(30)")
    monkeypatch.setattr(checkpoint, "SQLITE_TIMEOUT", 0.2)
    started = time.monotonic()
    with pytest.raises(checkpoint.CheckpointError, match="database_validation_deadline"):
        checkpoint.validate_database_bounded(db)
    assert time.monotonic() - started < 10


def test_decrypt_refuses_nonempty_workspace_without_removing_it(tmp_path):
    work = tmp_path / "private"
    work.mkdir(mode=0o700)
    original = work / "input.age"
    original.write_bytes(b"existing evidence")
    with pytest.raises(checkpoint.CheckpointError, match="empty_private_workspace"):
        checkpoint.decrypt_and_validate(
            tmp_path / "missing", tmp_path / "identity", work, "a" * 64, COMMIT
        )
    assert original.read_bytes() == b"existing evidence"


def test_existing_extract_directory_is_never_modified(tmp_path, monkeypatch):
    monkeypatch.setattr(checkpoint, "root_required", lambda: None)
    monkeypatch.setattr(checkpoint, "directories", lambda *a, **kw: None)
    original = tmp_path / "data"
    original.mkdir()
    sentinel = original / "sentinel"
    sentinel.write_bytes(b"untouched")
    with pytest.raises(checkpoint.CheckpointError, match="new_absolute_private"):
        checkpoint.verify_checkpoint(
            tmp_path / "missing", tmp_path / "identity", original, "a" * 64, COMMIT
        )
    assert sentinel.read_bytes() == b"untouched"


@pytest.mark.skipif(os.name != "posix", reason="POSIX SQLite permissions")
@pytest.mark.parametrize("kind", ["parent-link", "wal-link", "shm-link", "hardlink", "oversized"])
def test_online_snapshot_rejects_untrusted_source_before_start(tmp_path, monkeypatch, kind):
    parent = tmp_path / "data"
    parent.mkdir(mode=0o750)
    source = parent / "state.sqlite3"
    initialize(source)
    source.chmod(0o640)
    if kind == "parent-link":
        link = tmp_path / "linked"
        link.symlink_to(parent, target_is_directory=True)
        source = link / source.name
    elif kind in {"wal-link", "shm-link"}:
        suffix = "-wal" if kind == "wal-link" else "-shm"
        Path(str(source) + suffix).symlink_to(tmp_path / "missing")
    elif kind == "hardlink":
        os.link(source, tmp_path / "linked")
    else:
        monkeypatch.setattr(checkpoint, "DATABASE_LIMIT", 1)
    monkeypatch.setattr(checkpoint.subprocess, "run", lambda *a, **kw: pytest.fail("unsafe source"))
    with pytest.raises(checkpoint.CheckpointError):
        checkpoint.online_snapshot(source, tmp_path / "snapshot", owner_uid=os.getuid())


@pytest.mark.skipif(os.name != "posix", reason="POSIX SQLite permissions")
def test_snapshot_busy_deadline_is_reported_without_stopping_writers(tmp_path, monkeypatch):
    source = tmp_path / "state.sqlite3"
    initialize(source)
    source.chmod(0o640)

    def timed_out(arguments, **kwargs):
        assert kwargs["timeout"] == checkpoint.SNAPSHOT_TIMEOUT
        assert arguments[-2:] == [str(os.getuid()), str(os.getgid())]
        raise subprocess.TimeoutExpired(arguments, kwargs["timeout"])

    monkeypatch.setattr(checkpoint.subprocess, "run", timed_out)
    with pytest.raises(checkpoint.CheckpointError, match="online_snapshot_deadline"):
        checkpoint.online_snapshot(source, tmp_path / "snapshot", owner_uid=os.getuid())


@pytest.mark.skipif(os.name != "posix", reason="POSIX advisory locks")
def test_busy_management_lock_releases_all_earlier_locks(tmp_path, monkeypatch):
    import fcntl

    events = []
    lockfile = tmp_path / "transaction.lock"
    lockfile.touch(mode=0o600)

    @contextmanager
    def earlier():
        events.append("entered")
        try:
            yield
        finally:
            events.append("released")

    fake = SimpleNamespace(
        production_storage=SimpleNamespace(
            migration_lock=earlier, shared_lock=deps.production_storage.shared_lock
        ),
        production_management_vpn=SimpleNamespace(STATE=tmp_path),
    )
    monkeypatch.setattr(deps.production_storage, "ROOT_UID", os.getuid())
    monkeypatch.setattr(deps.production_storage, "directory", lambda *a, **kw: None)
    with lockfile.open("rb") as held:
        fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(BlockingIOError):
            with checkpoint.checkpoint_locks(fake):
                pytest.fail("busy lock cannot enter checkpoint")
    assert events == ["entered", "released"]


def test_frozen_source_inventory_contains_storage_verification_templates(tmp_path):
    # Exercise the real transitive file reads from only the exported source set.
    for name in checkpoint.SOURCE_FILES:
        destination = tmp_path / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((ROOT / name).read_bytes())
    code = """
import json, sys
sys.path.insert(0, sys.argv[1])
import production_storage
volumes = {name: {"image": spec["old_image"]} for name, spec in production_storage.VOLUMES.items()}
print(json.dumps(sorted(production_storage.config_contents(volumes))))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", code, str(tmp_path / "deploy")],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert set(json.loads(result.stdout)) == set(deps.production_storage.CONFIG_PATHS)
