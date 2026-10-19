import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tarfile
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "release_installer", ROOT / "deploy/deploy_release.py"
)
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
COMMIT = "a" * 40


def bundle(
    path, *, tamper=False, extra=None, requirements=b"fastapi==0.142.2\n", change_manifest=None
):
    files = {
        "frontend/index.html": b"<h1>SUDO</h1>",
        "requirements.txt": requirements,
        "wheels/sudo_mirror-0.1.0-py3-none-any.whl": b"wheel fixture",
    }
    manifest = {
        "format": 1,
        "commit": COMMIT,
        "version": "v0.1.0-dev.1",
        "run_id": 1,
        "files": {
            name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in files.items()
        },
    }
    if change_manifest:
        manifest = change_manifest(manifest)
    if tamper:
        files["frontend/index.html"] = b"tampered"
    files["manifest.json"] = json.dumps(manifest).encode()
    with tarfile.open(path, "w:gz") as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        if extra:
            archive.addfile(extra, io.BytesIO(b"x") if extra.isfile() else None)
    return path


def test_verified_release_extracts_only_manifest_files(tmp_path):
    target = tmp_path / "unpack"
    target.mkdir()
    manifest = installer.unpack_verified(bundle(tmp_path / "valid.tgz"), target, COMMIT)
    assert manifest["commit"] == COMMIT
    assert (target / "frontend/index.html").read_bytes() == b"<h1>SUDO</h1>"


def test_installed_development_entry_cannot_select_native_or_guest_profile(monkeypatch):
    monkeypatch.setattr(
        installer, "__file__", str(Path("/usr/local/sbin/sudo-deploy-release").absolute())
    )
    for profile in ("production", "mirror-development", "ci-reduced", "unknown"):
        with pytest.raises(ValueError, match="installed_target_profile_is_fixed"):
            installer.validate_install_host(profile)


def test_installed_production_entry_rejects_every_other_role_before_loading_guard(monkeypatch):
    monkeypatch.setattr(
        installer,
        "__file__",
        str(Path("/usr/local/sbin/sudo-deploy-production-release").absolute()),
    )
    for profile in ("development", "mirror-development", "ci-reduced", "unknown"):
        with pytest.raises(ValueError, match="installed_target_profile_is_fixed"):
            installer.validate_install_host(profile)


@pytest.mark.parametrize("arguments", [["--profile", "development"], ["--profile", "production"]])
def test_installed_production_cli_cannot_accept_profile_options(monkeypatch, arguments):
    monkeypatch.setattr(
        installer,
        "__file__",
        str(Path("/usr/local/sbin/sudo-deploy-production-release").absolute()),
    )
    monkeypatch.setattr(installer, "install", lambda *_: pytest.fail("installer reached"))
    monkeypatch.setattr(sys, "argv", ["installed", COMMIT, *arguments])
    with pytest.raises(SystemExit) as stopped:
        installer.main()
    assert stopped.value.code == 2


def test_installed_production_cli_always_selects_production(monkeypatch):
    monkeypatch.setattr(
        installer,
        "__file__",
        str(Path("/usr/local/sbin/sudo-deploy-production-release").absolute()),
    )
    seen = []
    monkeypatch.setattr(installer, "install", lambda *args: seen.append(args))
    monkeypatch.setattr(sys, "argv", ["installed", COMMIT])
    installer.main()
    assert seen == [(COMMIT, "production")]


def test_installed_development_cli_preserves_explicit_development_option(monkeypatch):
    monkeypatch.setattr(
        installer, "__file__", str(Path("/usr/local/sbin/sudo-deploy-release").absolute())
    )
    seen = []
    monkeypatch.setattr(installer, "install", lambda *args: seen.append(args))
    monkeypatch.setattr(sys, "argv", ["installed", COMMIT, "--profile", "development"])
    installer.main()
    assert seen == [(COMMIT, "development")]


@pytest.fixture
def trusted_guard(tmp_path, monkeypatch):
    source = tmp_path / "deploy"
    source.mkdir()
    guard = source / "runtime_profile.py"
    guard.write_text(
        "def validate_install_target(profile):\n    raise RuntimeError('trusted:' + profile)\n"
    )
    monkeypatch.setattr(installer, "__file__", str(source / "deploy_release.py"))
    original_lstat, original_fstat = Path.lstat, os.fstat
    flags = {"writable": False, "owner": 0, "links": 1, "changed": False}

    def metadata(value, directory=False):
        values = list(value)
        values[0] = (
            (stat.S_IFDIR | 0o755)
            if directory
            else (stat.S_IFREG | (0o666 if flags["writable"] else 0o644))
        )
        values[3], values[4] = flags["links"], flags["owner"]
        return os.stat_result(values)

    def lstat(path, *args, **kwargs):
        if path == guard:
            return metadata(original_lstat(path, *args, **kwargs))
        # Parent ownership is independently enforced; the fixture models a private
        # root-owned tree while retaining real file/open/inode/size operations.
        values = list(original_lstat(path, *args, **kwargs))
        values[0], values[4] = stat.S_IFDIR | 0o755, 0
        return os.stat_result(values)

    def fstat(fd):
        value = metadata(original_fstat(fd))
        if flags["changed"]:
            values = list(value)
            values[1] += 1
            return os.stat_result(values)
        return value

    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(os, "fstat", fstat)
    return guard, flags


def test_installer_loads_only_sibling_guard_despite_import_path_shadow(trusted_guard, monkeypatch):
    monkeypatch.setitem(
        sys.modules,
        "runtime_profile",
        SimpleNamespace(validate_install_target=lambda _: pytest.fail("shadowed import used")),
    )
    with pytest.raises(RuntimeError, match="trusted:mirror-development"):
        installer.validate_install_host("mirror-development")


def test_production_source_loads_the_same_trusted_sibling_guard(trusted_guard):
    with pytest.raises(RuntimeError, match="trusted:production"):
        installer.validate_install_host("production")


@pytest.mark.parametrize(
    "field,value", [("writable", True), ("owner", 1000), ("links", 2), ("changed", True)]
)
def test_installer_rejects_unsafe_guard_before_executing_it(trusted_guard, field, value):
    trusted_guard[1][field] = value
    with pytest.raises(ValueError, match="unsafe_host_guard_file|host_guard_file_changed"):
        installer.validate_install_host("mirror-development")


def test_installer_rejects_oversized_guard_before_execution(trusted_guard):
    trusted_guard[0].write_bytes(b"#" * 65537)
    with pytest.raises(ValueError, match="unsafe_host_guard_file"):
        installer.validate_install_host("mirror-development")


def test_tampered_file_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="manifest"):
        installer.unpack_verified(
            bundle(tmp_path / "bad.tgz", tamper=True), tmp_path / "unpack", COMMIT
        )


@pytest.mark.parametrize(
    "name",
    ["../escape", "/absolute", "frontend/../../escape", "frontend\\escape", "frontend/index.html"],
)
def test_traversal_and_duplicate_paths_are_rejected(tmp_path, name):
    member = tarfile.TarInfo(name)
    member.size = 1
    with pytest.raises(ValueError, match="unsafe|duplicate"):
        installer.unpack_verified(
            bundle(tmp_path / "bad.tgz", extra=member), tmp_path / "unpack", COMMIT
        )
    assert not (tmp_path / "escape").exists()


def test_symlink_is_rejected(tmp_path):
    member = tarfile.TarInfo("frontend/link")
    member.type = tarfile.SYMTYPE
    member.linkname = "/etc/shadow"
    with pytest.raises(ValueError, match="unsafe"):
        installer.unpack_verified(
            bundle(tmp_path / "bad.tgz", extra=member), tmp_path / "unpack", COMMIT
        )


def test_wrong_commit_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="identity"):
        installer.unpack_verified(bundle(tmp_path / "bad.tgz"), tmp_path / "unpack", "b" * 40)


def test_dependency_options_and_network_urls_are_rejected(tmp_path):
    with pytest.raises(ValueError, match="exact package pins"):
        installer.unpack_verified(
            bundle(tmp_path / "bad.tgz", requirements=b"--extra-index-url https://example.com\n"),
            tmp_path / "unpack",
            COMMIT,
        )


def test_safe_windows_dependency_marker_is_accepted(tmp_path):
    result = installer.unpack_verified(
        bundle(tmp_path / "valid.tgz", requirements=b'colorama==0.4.6; sys_platform == "win32"\n'),
        tmp_path / "unpack",
        COMMIT,
    )
    assert result["commit"] == COMMIT


@pytest.mark.parametrize(
    "change",
    [
        lambda value: [],
        lambda value: None,
        lambda value: {**value, "format": True},
        lambda value: {**value, "version": None},
        lambda value: {**value, "version": ["v1"]},
        lambda value: {**value, "run_id": True},
        lambda value: {**value, "files": list(value["files"])},
        lambda value: {**value, "files": {name: None for name in value["files"]}},
        lambda value: {
            **value,
            "files": {
                name: {**metadata, "bytes": True} for name, metadata in value["files"].items()
            },
        },
        lambda value: {
            **value,
            "files": {
                name: {**metadata, "sha256": []} for name, metadata in value["files"].items()
            },
        },
    ],
)
def test_malformed_manifest_types_fail_closed_before_extraction(tmp_path, change):
    target = tmp_path / "unpack"
    with pytest.raises(ValueError, match="manifest"):
        installer.unpack_verified(
            bundle(tmp_path / "bad.tgz", change_manifest=change), target, COMMIT
        )
    assert not target.exists()


def db_value(path):
    connection = sqlite3.connect(path)
    try:
        return connection.execute("SELECT value FROM fixture").fetchone()[0]
    finally:
        connection.close()


@pytest.fixture
def deployment(tmp_path, monkeypatch):
    """Real files/SQLite and transaction flow; OS identities/services are isolated."""
    base = tmp_path / "opt"
    releases = base / "releases"
    state = tmp_path / "state"
    work = tmp_path / "work"
    releases.mkdir(parents=True)
    state.mkdir()
    work.mkdir()
    old = releases / ("b" * 40)
    old.mkdir()
    current = SimpleNamespace(target=old)
    current.is_symlink = lambda: current.target is not None
    current.exists = lambda: current.target is not None
    current.resolve = lambda strict=False: current.target.resolve(strict=strict)
    monkeypatch.setattr(installer, "BASE", base)
    monkeypatch.setattr(installer, "RELEASES", releases)
    monkeypatch.setattr(installer, "STATE", state)
    monkeypatch.setattr(installer, "WORK", work)
    monkeypatch.setattr(installer, "CURRENT", current)
    monkeypatch.setattr(installer, "switch", lambda target: setattr(current, "target", target))
    monkeypatch.setattr(installer.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(installer, "validate_install_host", lambda profile: None)
    for name in ("chown", "fchown", "fchmod"):
        monkeypatch.setattr(installer.os, name, lambda *args, **kwargs: None, raising=False)
    monkeypatch.setitem(sys.modules, "fcntl", SimpleNamespace(LOCK_EX=1, flock=lambda *args: None))
    monkeypatch.setitem(
        sys.modules, "grp", SimpleNamespace(getgrnam=lambda name: SimpleNamespace(gr_gid=0))
    )
    monkeypatch.setitem(
        sys.modules, "pwd", SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=0))
    )
    monkeypatch.setattr(installer, "ownership", lambda *args: None)
    monkeypatch.setattr(
        installer.shutil, "disk_usage", lambda path: SimpleNamespace(free=4 * 1024**3)
    )
    monkeypatch.setattr(
        installer,
        "writer_units",
        lambda: {"sudo-monitor.timer": (True, True), "sudo-monitor.service": (True, False)},
    )
    upload = bundle(tmp_path / "release.tgz").read_bytes()
    monkeypatch.setattr(installer.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(upload)))
    database = state / "state.sqlite3"
    connection = sqlite3.connect(database)
    try:
        connection.execute("CREATE TABLE fixture(value TEXT)")
        connection.execute("INSERT INTO fixture VALUES ('before')")
        connection.commit()
    finally:
        connection.close()
    old_record = json.dumps({"commit": old.name, "run_id": 0}).encode()
    (work / "last-success.json").write_bytes(old_record)
    (state / "deployment.json").write_bytes(old_record)
    commands = []
    health = []

    def execute(command, **kwargs):
        commands.append(command)
        if command[-1] == "init-db":
            connection = sqlite3.connect(database)
            try:
                connection.execute("UPDATE fixture SET value='after'")
                connection.execute("CREATE TABLE new_schema(id INTEGER)")
                connection.commit()
            finally:
                connection.close()

    monkeypatch.setattr(installer, "execute", execute)
    monkeypatch.setattr(installer, "check_health", lambda commit: health.append(commit))
    return SimpleNamespace(
        base=base,
        releases=releases,
        state=state,
        work=work,
        old=old,
        current=current,
        database=database,
        old_record=old_record,
        commands=commands,
        health=health,
        execute=execute,
    )


def test_incomplete_backup_is_not_restored_and_active_monitor_returns(deployment, monkeypatch):
    def incomplete_backup(database, backup):
        backup.write_bytes(b"incomplete SQLite backup")
        raise OSError("backup interrupted")

    monkeypatch.setattr(installer, "backup_database", incomplete_backup)
    with pytest.raises(OSError, match="backup interrupted"):
        installer.install(COMMIT)
    assert db_value(deployment.database) == "before"
    assert deployment.current.target == deployment.old
    assert ["systemctl", "start", "sudo-monitor.timer"] in deployment.commands
    assert deployment.health == [deployment.old.name]
    assert not list(deployment.work.glob("release-*"))


def test_wrong_install_host_is_rejected_before_files_services_or_upload_are_touched(
    deployment, monkeypatch
):
    seen = []

    def reject(profile):
        seen.append(profile)
        raise ValueError("development_host_identity_invalid")

    monkeypatch.setattr(installer, "validate_install_host", reject)
    monkeypatch.setattr(
        installer, "secure_directory", lambda *args: pytest.fail("mutation before host guard")
    )
    with pytest.raises(ValueError, match="development_host_identity_invalid"):
        installer.install(COMMIT)
    assert seen == ["development"]
    assert installer.sys.stdin.buffer.tell() == 0
    assert deployment.commands == []
    assert db_value(deployment.database) == "before"


@pytest.mark.parametrize("failed", [False, True])
def test_production_migration_and_rollback_use_the_verified_target(deployment, monkeypatch, failed):
    environments = []
    checked = []

    def execute(command, **kwargs):
        if command[-1] == "init-db":
            environments.append(kwargs["env"])
        deployment.execute(command, **kwargs)

    def health(commit, environment):
        checked.append((commit, environment))
        if failed and commit == COMMIT:
            raise RuntimeError("candidate environment failed")

    monkeypatch.setattr(installer, "execute", execute)
    monkeypatch.setattr(installer, "check_health", health)
    if failed:
        with pytest.raises(RuntimeError, match="candidate environment failed"):
            installer.install(COMMIT, "production")
        assert db_value(deployment.database) == "before"
        assert deployment.current.target == deployment.old
        assert checked == [(COMMIT, "production"), (deployment.old.name, "production")]
    else:
        installer.install(COMMIT, "production")
        assert db_value(deployment.database) == "after"
        assert checked == [(COMMIT, "production")]
    assert len(environments) == 1
    assert environments[0]["SUDO_ENVIRONMENT"] == "production"
    assert environments[0]["SUDO_PUBLIC_BASE_URL"] == "https://sudo.kevin.moe"
    assert environments[0]["SUDO_COMMIT"] == COMMIT


@pytest.mark.parametrize("returned", ["production", "development", None])
def test_production_health_requires_ready_matching_commit_and_environment(monkeypatch, returned):
    calls = []

    def response(url, **kwargs):
        calls.append(url)
        body = (
            {"status": "ready"}
            if url.endswith("/readyz")
            else {"commit": COMMIT, "environment": returned}
        )
        stream = io.BytesIO(json.dumps(body).encode())
        stream.status = 200
        return stream

    monkeypatch.setattr(installer.urllib.request, "urlopen", response)
    monkeypatch.setattr(installer.time, "sleep", lambda _: None)
    if returned == "production":
        installer.check_health(COMMIT, "production")
        assert len(calls) == 2
    else:
        with pytest.raises(RuntimeError, match="API environment does not match"):
            installer.check_health(COMMIT, "production")
        assert len(calls) == 60


def test_metadata_failure_rolls_back_database_code_and_records(deployment, monkeypatch):
    write = installer.atomic_write
    failed = False

    def fail_new_success_record(path, data, **kwargs):
        nonlocal failed
        if path == deployment.work / "last-success.json" and not failed:
            failed = True
            raise OSError("metadata disk failure")
        write(path, data, **kwargs)

    monkeypatch.setattr(installer, "atomic_write", fail_new_success_record)
    with pytest.raises(OSError, match="metadata disk failure"):
        installer.install(COMMIT)
    assert deployment.health == [COMMIT, deployment.old.name]
    assert deployment.current.target == deployment.old
    assert db_value(deployment.database) == "before"
    assert (deployment.work / "last-success.json").read_bytes() == deployment.old_record
    assert (deployment.state / "deployment.json").read_bytes() == deployment.old_record
    assert ["systemctl", "start", "sudo-monitor.timer"] in deployment.commands
    assert not (deployment.releases / COMMIT).exists()


def test_pruning_failure_keeps_successful_deployment(deployment, monkeypatch, capsys):
    stale = deployment.releases / ("c" * 40)
    stale.mkdir()
    remove = installer.shutil.rmtree

    def fail_stale_cleanup(path, *args, **kwargs):
        if path == stale:
            raise OSError("cleanup denied")
        return remove(path, *args, **kwargs)

    monkeypatch.setattr(installer.shutil, "rmtree", fail_stale_cleanup)
    installer.install(COMMIT)
    assert deployment.current.target == deployment.releases / COMMIT
    assert db_value(deployment.database) == "after"
    assert json.loads((deployment.work / "last-success.json").read_bytes())["commit"] == COMMIT
    assert deployment.health == [COMMIT]
    output = capsys.readouterr()
    assert "release pruning failed" in output.err
    assert json.loads(output.out)["deployed"] == COMMIT


def test_failed_rollback_retains_valid_backup_for_recovery(deployment, monkeypatch):
    def health_failure(commit):
        raise RuntimeError("health failed")

    monkeypatch.setattr(installer, "check_health", health_failure)
    with pytest.raises(RuntimeError, match="recovery files retained"):
        installer.install(COMMIT)
    backups = list(deployment.work.glob("release-*/state.sqlite3.backup"))
    assert len(backups) == 1
    assert db_value(backups[0]) == "before"
    assert db_value(deployment.database) == "before"


@pytest.mark.parametrize("timer_active", [False, True])
def test_monitor_stops_before_database_and_only_active_timer_restarts(
    deployment, monkeypatch, timer_active
):
    monkeypatch.setattr(
        installer,
        "writer_units",
        lambda: {"sudo-monitor.timer": (True, timer_active), "sudo-monitor.service": (True, False)},
    )
    backup = installer.backup_database

    def assert_stopped_then_backup(database, destination):
        assert deployment.commands[-3:] == [
            ["systemctl", "stop", "sudo-monitor.timer"],
            ["systemctl", "stop", "sudo-monitor.service"],
            ["systemctl", "stop", "sudo-api.service"],
        ]
        backup(database, destination)

    monkeypatch.setattr(installer, "backup_database", assert_stopped_then_backup)
    installer.install(COMMIT)
    assert (["systemctl", "start", "sudo-monitor.timer"] in deployment.commands) == timer_active


def test_absent_monitor_units_are_not_managed(deployment, monkeypatch):
    monkeypatch.setattr(installer, "writer_units", lambda: {})
    installer.install(COMMIT)
    assert not any("sudo-monitor" in " ".join(command) for command in deployment.commands)


@pytest.mark.parametrize("fail_health", [False, True])
def test_all_writers_stop_before_backup_and_schedules_restore(deployment, monkeypatch, fail_health):
    states = {
        name + suffix: (True, suffix == ".timer")
        for name in installer.WRITER_NAMES
        for suffix in (".timer", ".service")
    }
    states["sudo-iso-worker.timer"] = (True, False)
    states["sudo-iso-worker.service"] = (True, True)
    monkeypatch.setattr(installer, "writer_units", lambda: states)
    backup = installer.backup_database

    def after_stop(database, destination):
        assert deployment.commands[-3:] == [
            ["systemctl", "stop", *[unit for unit in states if unit.endswith(".timer")]],
            ["systemctl", "stop", *[unit for unit in states if unit.endswith(".service")]],
            ["systemctl", "stop", "sudo-api.service"],
        ]
        backup(database, destination)

    monkeypatch.setattr(installer, "backup_database", after_stop)

    def health(commit):
        if fail_health and commit == COMMIT:
            raise RuntimeError("candidate failed")

    monkeypatch.setattr(installer, "check_health", health)
    if fail_health:
        with pytest.raises(RuntimeError, match="candidate failed"):
            installer.install(COMMIT)
        assert db_value(deployment.database) == "before"
    else:
        installer.install(COMMIT)
        assert db_value(deployment.database) == "after"
    active_timers = [
        unit for unit, (_, active) in states.items() if active and unit.endswith(".timer")
    ]
    assert ["systemctl", "start", *active_timers] in deployment.commands
    assert ["systemctl", "start", "--no-block", "sudo-iso-worker.service"] in deployment.commands


def test_new_database_is_removed_on_failed_migration_even_with_previous_release(
    deployment, monkeypatch
):
    deployment.database.unlink()

    def fail_migration(command, **kwargs):
        deployment.commands.append(command)
        if command[-1] == "init-db":
            deployment.database.write_bytes(b"partially created database")
            raise RuntimeError("migration failed")

    monkeypatch.setattr(installer, "execute", fail_migration)
    with pytest.raises(RuntimeError, match="migration failed"):
        installer.install(COMMIT)
    assert not deployment.database.exists()
    assert deployment.current.target == deployment.old


def test_backup_includes_committed_wal_transactions(tmp_path):
    database = tmp_path / "state.sqlite3"
    connection = sqlite3.connect(database)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA wal_autocheckpoint=0")
        connection.execute("CREATE TABLE fixture(value TEXT)")
        connection.execute("INSERT INTO fixture VALUES ('committed in WAL')")
        connection.commit()
        assert Path(str(database) + "-wal").stat().st_size > 0
        backup = tmp_path / "verified.backup"
        installer.backup_database(database, backup)
        assert db_value(backup) == "committed in WAL"
    finally:
        connection.close()


def test_same_commit_deployment_keeps_actual_previous_release(deployment, monkeypatch):
    current_release = deployment.releases / COMMIT
    current_release.mkdir()
    deployment.current.target = current_release
    record = {"commit": COMMIT, "run_id": 1, "previous_commit": deployment.old.name}
    (deployment.work / "last-success.json").write_text(json.dumps(record))
    # The test exercises retention, independent of Unix ownership validation.
    monkeypatch.setattr(installer, "verify_existing_release", lambda *args: None)
    installer.install(COMMIT)
    assert deployment.old.is_dir()
    assert deployment.current.target == current_release
    result = json.loads((deployment.work / "last-success.json").read_bytes())
    assert result["previous_commit"] == deployment.old.name


def test_installer_disables_unpinned_wheel_dependency_resolution(deployment):
    installer.install(COMMIT)
    pip_install = next(
        command for command in deployment.commands if "pip" in command and "install" in command
    )
    assert "--no-index" in pip_install and "--no-deps" in pip_install
    assert any(command[-2:] == ["pip", "check"] for command in deployment.commands)


def test_monitor_probe_accepts_missing_units_but_not_systemctl_errors(monkeypatch):
    monkeypatch.setattr(
        installer.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1, stdout="LoadState=not-found\nActiveState=inactive\n"
        ),
    )
    assert all(value == (False, False) for value in installer.writer_units().values())
    monkeypatch.setattr(
        installer.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=1, stdout=""),
    )
    with pytest.raises(RuntimeError, match="cannot determine writer unit state"):
        installer.writer_units()


@pytest.mark.skipif(os.name != "posix", reason="Linux installer filesystem security check")
def test_atomic_record_write_replaces_symlink_without_overwriting_target(tmp_path, monkeypatch):
    target = tmp_path / "protected"
    target.write_bytes(b"unchanged")
    record = tmp_path / "deployment.json"
    record.symlink_to(target)
    monkeypatch.setattr(installer.os, "fchown", lambda *args: None)
    installer.atomic_write(record, b'{"commit": "new"}')
    assert not record.is_symlink()
    assert target.read_bytes() == b"unchanged"
    assert record.read_bytes() == b'{"commit": "new"}'


@pytest.mark.skipif(os.name != "posix", reason="Linux installer filesystem security check")
def test_database_backup_rejects_symlink_source(tmp_path):
    target = tmp_path / "protected"
    target.write_bytes(b"unchanged")
    database = tmp_path / "state.sqlite3"
    database.symlink_to(target)
    with pytest.raises(OSError):
        installer.backup_database(database, tmp_path / "backup")
    assert target.read_bytes() == b"unchanged"
