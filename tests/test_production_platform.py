"""Production platform host gates, credentials and real-file transaction rollback."""

import base64
from contextlib import nullcontext
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
from types import SimpleNamespace

import pytest


DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
sys.path.insert(0, str(DEPLOY))
try:
    spec = importlib.util.spec_from_file_location(
        "production_platform", DEPLOY / "production_platform.py"
    )
    platform = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(platform)
finally:
    sys.path.pop(0)

COMMIT = "a" * 40
PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
PUBLIC = (
    "ssh-ed25519 "
    + base64.b64encode(PREFIX + bytes(range(32))).decode()
    + " SUDO-production-release"
)
PASSWORD = "kevin:$2b$12$" + "a" * 53
CREDENTIALS = {"deployment_public_key": PUBLIC, "operator_htpasswd": PASSWORD}
OLD_ENVIRONMENT = (
    b"SUDO_ENVIRONMENT=development\nSUDO_PUBLIC_BASE_URL=https://dev.sudo.kevin.moe\n"
    b"SUDO_STATE_DIR=/var/lib/sudo-mirror\nSUDO_DB_PATH=/var/lib/sudo-mirror/state.sqlite3\n"
)


def test_identity_output_is_fixed_to_one_restricted_production_principal():
    authorization, password = platform.identities(CREDENTIALS)
    assert (
        authorization
        == (
            'restrict,command="/usr/local/sbin/sudo-production-deploy-entry" ' + PUBLIC + "\n"
        ).encode()
    )
    assert password == (PASSWORD + "\n").encode()
    assert b"sudo-deploy-release" not in authorization


@pytest.mark.parametrize(
    "change",
    [
        {"deployment_public_key": PUBLIC + "\n" + PUBLIC},
        {"deployment_public_key": PUBLIC.replace("ssh-ed25519 ", "ssh-rsa ")},
        {"deployment_public_key": PUBLIC.replace("SUDO-production-release", "SUDO-development")},
        {"deployment_public_key": 'command="id" ' + PUBLIC},
        {
            "deployment_public_key": "ssh-ed25519 "
            + base64.b64encode(PREFIX + bytes(32)).decode()
            + " SUDO-production-release"
        },
        {
            "deployment_public_key": "ssh-ed25519 "
            + base64.b64encode(b"x" * 51).decode()
            + " SUDO-production-release"
        },
        {"operator_htpasswd": "kevin:plaintext-secret"},
        {"operator_htpasswd": PASSWORD.replace("$12$", "$04$")},
        {"operator_htpasswd": PASSWORD.replace("kevin:", "admin:")},
        {"operator_htpasswd": PASSWORD + "\nother:" + PASSWORD},
        {"unrecognized": "secret"},
    ],
)
def test_unreviewed_keys_hashes_or_extra_identity_fields_fail_without_echo(change):
    with pytest.raises(platform.PlatformError) as refused:
        platform.identities({**CREDENTIALS, **change})
    assert PUBLIC not in str(refused.value) and PASSWORD not in str(refused.value)
    assert "plaintext-secret" not in str(refused.value)


@pytest.mark.parametrize(
    "content",
    [
        OLD_ENVIRONMENT + b"SUDO_ENVIRONMENT=production\n",
        OLD_ENVIRONMENT.replace(b"https://dev.sudo.kevin.moe", b"https://sudo.kevin.moe"),
        OLD_ENVIRONMENT.replace(b"SUDO_ENVIRONMENT=development", b"SUDO_ENVIRONMENT=production"),
        OLD_ENVIRONMENT.replace(b"/var/lib/sudo-mirror/state.sqlite3", b"/tmp/other.sqlite3"),
        OLD_ENVIRONMENT + b"not-an-assignment\n",
    ],
)
def test_previous_environment_rejects_ambiguous_roles_and_other_databases(content):
    with pytest.raises(platform.PlatformError, match="unrecognized_existing_environment"):
        platform.previous_environment(content)


def test_production_environment_contains_only_matching_runtime_paths_and_flags():
    result = platform.previous_environment(platform.environment())
    assert result["SUDO_ENVIRONMENT"] == "production"
    assert result["SUDO_PUBLIC_BASE_URL"] == "https://sudo.kevin.moe"
    assert result["SUDO_ISO_STORAGE_REQUIRED"] == "1"
    assert result["SUDO_APT_STORAGE_REQUIRED"] == "1"
    assert result["SUDO_NETWORK_INTERFACES"] == "eth0"
    assert platform.previous_environment(OLD_ENVIRONMENT)["SUDO_ENVIRONMENT"] == "development"


@pytest.mark.parametrize(
    "scenario", ["exact-sticky", "unsticky", "other-sticky", "parent-writable"]
)
def test_only_exact_root_owned_sticky_run_lock_is_exempted(tmp_path, monkeypatch, scenario):
    monkeypatch.setattr(platform, "ROOT", tmp_path)
    folder = tmp_path / ("run/lock" if scenario != "other-sticky" else "run/other")

    def attributes(filename):
        mode = 0o755
        if filename == folder:
            mode = 0o777 if scenario == "unsticky" else 0o1777
        if scenario == "parent-writable" and filename == folder.parent:
            mode = 0o777
        return SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=platform.ROOT_UID)

    monkeypatch.setattr(Path, "lstat", attributes)
    if scenario == "exact-sticky":
        platform.trusted_directory(folder, lock_parent=True)
        with pytest.raises(platform.PlatformError):
            platform.trusted_directory(folder)
    else:
        with pytest.raises(platform.PlatformError, match="unsafe_configuration_directory"):
            platform.trusted_directory(folder, lock_parent=True)


@pytest.fixture
def transaction(tmp_path, monkeypatch):
    root = tmp_path / "host"
    root.mkdir()
    source = tmp_path / "source"
    source.mkdir()
    state = root / "var/lib/sudo-production-platform"
    credentials = platform.identities(CREDENTIALS)
    mapping = {
        "/etc/sudo-mirror/app.env": (platform.environment(), 0o640, 0),
        "/usr/local/sbin/runtime_profile.py": (b"production guard\n", 0o644, 0),
        "/usr/local/sbin/sudo-deploy-production-release": (b"production installer\n", 0o755, 0),
        "/etc/systemd/system/sudo-api.service": (b"production api unit\n", 0o644, 0),
        "/etc/nginx/sudo-production.htpasswd": (credentials[1], 0o640, 0),
        "/home/sudo-deploy/.ssh/authorized_keys": (credentials[0], 0o644, 0),
        "/etc/sudoers.d/sudo-deploy": (b"production sudoers\n", 0o440, 0),
        "/etc/logrotate.d/sudo-production": (b"reviewed rotation\n", 0o644, 0),
    }
    for filename in mapping:
        target = root / filename.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
    original = {
        "/etc/sudo-mirror/app.env": OLD_ENVIRONMENT,
        "/usr/local/sbin/runtime_profile.py": b"old trusted guard\n",
        "/etc/systemd/system/sudo-api.service": b"old api unit\n",
        "/home/sudo-deploy/.ssh/authorized_keys": b"old restricted key\n",
        "/etc/sudoers.d/sudo-deploy": b"old sudoers\n",
    }
    for filename, content in original.items():
        (root / filename.lstrip("/")).write_bytes(content)
    database = root / "var/lib/sudo-mirror/state.sqlite3"
    database.parent.mkdir(parents=True)
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE fixture(value TEXT)")
        connection.execute("INSERT INTO fixture VALUES ('unchanged')")
    monkeypatch.setattr(platform, "ROOT", root)
    monkeypatch.setattr(platform, "STATE", state)
    monkeypatch.setattr(platform, "SOURCE", source)
    monkeypatch.setattr(platform, "trusted_directory", lambda *args, **kwargs: None)
    monkeypatch.setattr(platform, "read_config", lambda filename: filename.read_bytes())
    monkeypatch.setattr(
        platform, "write", lambda filename, data, mode, gid=0: filename.write_bytes(data)
    )
    monkeypatch.setattr(platform, "lock", lambda _: nullcontext())
    monkeypatch.setattr(platform, "maintenance_gate", lambda: None)
    monkeypatch.setattr(platform, "prepare_access_log", lambda *_: None)
    monkeypatch.setattr(platform, "installation_files", lambda *_: mapping)
    monkeypatch.setattr(
        platform.os,
        "statvfs",
        lambda _: SimpleNamespace(f_bavail=10 * 1024**3, f_frsize=1),
        raising=False,
    )
    monkeypatch.setitem(
        sys.modules, "grp", SimpleNamespace(getgrnam=lambda _: SimpleNamespace(gr_gid=0))
    )
    monkeypatch.setitem(
        sys.modules, "pwd", SimpleNamespace(getpwnam=lambda _: SimpleNamespace(pw_uid=0))
    )
    events = []
    failure = {"command": None, "once": False, "active": None, "api": "active"}
    monkeypatch.setattr(
        platform.runtime_profile,
        "validate_install_target",
        lambda role: events.append(("identity", role)),
    )
    writers = {"sudo-monitor.timer": (True, True), "sudo-iso-worker.service": (True, False)}
    monkeypatch.setattr(platform.deploy_release, "writer_units", lambda: writers)
    monkeypatch.setattr(
        platform.deploy_release,
        "stop_writers",
        lambda value: events.append(("stop-writers", value)),
    )
    monkeypatch.setattr(
        platform.deploy_release,
        "restore_writers",
        lambda value: events.append(("restore-writers", value)),
    )

    def run(arguments):
        events.append(tuple(arguments))
        if arguments[:2] == ["systemctl", "show"]:
            if arguments[2] == "sudo-api.service":
                return failure["api"]
            return "active" if arguments[2] == failure["active"] else "inactive"
        if failure["command"] == tuple(arguments) and not failure["once"]:
            failure["once"] = True
            raise platform.PlatformError("synthetic_command_failure")
        return ""

    monkeypatch.setattr(platform, "run", run)
    return SimpleNamespace(
        root=root,
        state=state,
        mapping=mapping,
        original=original,
        events=events,
        failure=failure,
        writers=writers,
        database=database,
    )


def test_host_guard_failure_precedes_configuration_and_service_mutations(transaction, monkeypatch):
    def refuse(_):
        raise RuntimeError("wrong VM")

    monkeypatch.setattr(platform.runtime_profile, "validate_install_target", refuse)
    with pytest.raises(RuntimeError, match="wrong VM"):
        platform.configure(COMMIT, CREDENTIALS)
    assert transaction.events == []
    assert not transaction.state.exists()


@pytest.mark.parametrize("unit", platform.INACTIVE_UNITS)
def test_active_apt_or_metrics_requires_explicit_separate_migration(transaction, unit):
    transaction.failure["active"] = unit
    with pytest.raises(platform.PlatformError, match="active_runtime_requires_separate_migration"):
        platform.configure(COMMIT, CREDENTIALS)
    assert not transaction.state.exists()
    assert not any(event[0] == "stop-writers" for event in transaction.events)


def test_unknown_logrotate_configuration_is_preserved_before_service_stop(transaction):
    target = transaction.root / "etc/logrotate.d/sudo-production"
    target.write_bytes(b"unrelated rotation settings\n")
    with pytest.raises(platform.PlatformError, match="unmanaged_production_logrotate"):
        platform.configure(COMMIT, CREDENTIALS)
    assert target.read_bytes() == b"unrelated rotation settings\n"
    assert not transaction.state.exists()


def test_success_preserves_private_backups_and_database_without_starting_application(transaction):
    result = platform.configure(COMMIT, CREDENTIALS)
    assert result["application_stopped"] is True and result["public_stage"] == "maintenance"
    backup = Path(result["backup"])
    journal = json.loads((backup / "journal.json").read_text())
    assert journal["state"] == "configured"
    for name, (content, _, _) in transaction.mapping.items():
        assert (transaction.root / name.lstrip("/")).read_bytes() == content
    for name, content in transaction.original.items():
        assert (backup / journal["files"][name]["backup"]).read_bytes() == content
    with sqlite3.connect(backup / "state.sqlite3.backup") as connection:
        assert connection.execute("SELECT value FROM fixture").fetchone() == ("unchanged",)
    assert not any(event[:2] == ("systemctl", "start") for event in transaction.events)
    assert not any(event[0] == "restore-writers" for event in transaction.events)
    assert PUBLIC not in json.dumps(result) and PASSWORD not in json.dumps(result)


@pytest.mark.parametrize(
    "command",
    [
        ("systemctl", "daemon-reload"),
        ("visudo", "-c"),
        ("nginx", "-t"),
        ("systemctl", "reload", "nginx.service"),
    ],
)
def test_configuration_activation_failure_restores_all_old_files_and_services(transaction, command):
    transaction.failure["command"] = command
    with pytest.raises(platform.PlatformError, match="synthetic_command_failure"):
        platform.configure(COMMIT, CREDENTIALS)
    for name, content in transaction.original.items():
        assert (transaction.root / name.lstrip("/")).read_bytes() == content
    for name in set(transaction.mapping) - set(transaction.original):
        assert not (transaction.root / name.lstrip("/")).exists()
    assert ("systemctl", "start", "sudo-api.service") in transaction.events
    assert ("restore-writers", transaction.writers) in transaction.events
    journal = json.loads(next(transaction.state.glob("*/journal.json")).read_text())
    assert journal["state"] == "rolled_back"
    with sqlite3.connect(transaction.database) as connection:
        assert connection.execute("SELECT value FROM fixture").fetchone() == ("unchanged",)


def test_failed_database_backup_never_replaces_environment_and_restores_writers(
    transaction, monkeypatch
):
    def fail(*_):
        raise OSError("private database detail")

    monkeypatch.setattr(platform.deploy_release, "backup_database", fail)
    with pytest.raises(OSError):
        platform.configure(COMMIT, CREDENTIALS)
    for name, content in transaction.original.items():
        assert (transaction.root / name.lstrip("/")).read_bytes() == content
    assert ("systemctl", "start", "sudo-api.service") in transaction.events
    assert ("restore-writers", transaction.writers) in transaction.events


def test_failed_rollback_keeps_evidence_and_never_claims_restoration(transaction, monkeypatch):
    transaction.failure["command"] = ("nginx", "-t")
    monkeypatch.setattr(
        platform, "restore_files", lambda *_: (_ for _ in ()).throw(OSError("restore failed"))
    )
    with pytest.raises(OSError, match="restore failed"):
        platform.configure(COMMIT, CREDENTIALS)
    assert list(transaction.state.glob("*/state.sqlite3.backup"))
    journal = json.loads(next(transaction.state.glob("*/journal.json")).read_text())
    assert journal["state"] == "prepared"
    assert not any(event[0] == "restore-writers" for event in transaction.events)


def test_tampered_private_backup_cannot_replace_current_configuration(transaction):
    backup = transaction.root / "backup"
    backup.mkdir()
    (backup / "app-env").write_bytes(b"modified backup")
    target = transaction.root / "etc/sudo-mirror/app.env"
    before = target.read_bytes()
    with pytest.raises(platform.PlatformError, match="backup_integrity_failed"):
        platform.restore_files(
            {
                "/etc/sudo-mirror/app.env": {
                    "backup": "app-env",
                    "sha256": "0" * 64,
                    "mode": 0o640,
                    "gid": 0,
                }
            },
            backup,
        )
    assert target.read_bytes() == before


def test_interruption_during_install_restores_old_code_before_services_resume(
    transaction, monkeypatch
):
    original = platform.write
    interrupted = False

    def write(filename, data, mode, gid=0):
        nonlocal interrupted
        if filename == transaction.root / "etc/systemd/system/sudo-api.service" and not interrupted:
            interrupted = True
            raise KeyboardInterrupt
        return original(filename, data, mode, gid)

    monkeypatch.setattr(platform, "write", write)
    with pytest.raises(KeyboardInterrupt):
        platform.configure(COMMIT, CREDENTIALS)
    for name, content in transaction.original.items():
        assert (transaction.root / name.lstrip("/")).read_bytes() == content
    assert not (transaction.root / "usr/local/sbin/sudo-deploy-production-release").exists()
    assert ("systemctl", "start", "sudo-api.service") in transaction.events
    assert ("restore-writers", transaction.writers) in transaction.events


def test_cli_never_echoes_input_or_untrusted_exception_text(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["platform", "configure", "--commit", COMMIT])
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(CREDENTIALS)))
    monkeypatch.setattr(
        platform, "configure", lambda *_: (_ for _ in ()).throw(ValueError(PASSWORD))
    )
    assert platform.main() == 1
    output = capsys.readouterr().out
    assert json.loads(output)["reason"] == "production_platform_failed"
    assert PASSWORD not in output and PUBLIC not in output


@pytest.fixture
def posix_tree(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("Real ownership, permissions, symlinks and locks require Linux")
    monkeypatch.setattr(platform, "ROOT", tmp_path)
    monkeypatch.setattr(platform, "ROOT_UID", os.getuid())
    original = platform.trusted_directory

    def bounded(folder, *, lock_parent=False):
        # Assert production ancestors normally; model this test's temporary root
        # with its real uid without treating the host /tmp as managed production.
        for parent in (folder, *folder.parents):
            assert parent.is_relative_to(tmp_path)
            value = parent.lstat()
            shared = (
                lock_parent
                and parent == folder == tmp_path / "run/lock"
                and stat.S_IMODE(value.st_mode) == 0o1777
            )
            if (
                not stat.S_ISDIR(value.st_mode)
                or value.st_uid != os.getuid()
                or value.st_mode & 0o022
                and not shared
            ):
                raise platform.PlatformError("unsafe_configuration_directory")
            if parent == tmp_path:
                return

    monkeypatch.setattr(platform, "trusted_directory", bounded)
    return tmp_path, original


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "writable", "directory"])
def test_hostile_configuration_files_are_not_read_or_replaced(posix_tree, kind):
    root, _ = posix_tree
    config = root / "config"
    config.write_bytes(b"private original")
    target = root / "target"
    if kind == "symlink":
        target.symlink_to(config)
    elif kind == "hardlink":
        os.link(config, target)
    elif kind == "writable":
        target.write_bytes(b"unsafe")
        target.chmod(0o666)
    else:
        target.mkdir()
    with pytest.raises(platform.PlatformError):
        platform.write(target, b"replacement", 0o600, os.getgid())
    assert config.read_bytes() == b"private original"


def test_sticky_runtime_lock_parent_is_allowed_but_lock_descriptor_is_exclusive(posix_tree):
    root, _ = posix_tree
    folder = root / "run/lock"
    folder.mkdir(parents=True)
    folder.chmod(0o1777)
    target = folder / "sudo-production-platform.lock"
    with platform.lock(target):
        with pytest.raises(BlockingIOError):
            with platform.lock(target):
                pytest.fail("lock was acquired twice")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    target.unlink()
    foreign = root / "unrelated"
    foreign.write_text("preserve")
    target.symlink_to(foreign)
    with pytest.raises(OSError):
        with platform.lock(target):
            pytest.fail("symlink lock accepted")
    assert foreign.read_text() == "preserve"


def test_access_log_creation_and_reuse_never_truncate_existing_data(posix_tree, monkeypatch):
    root, _ = posix_tree
    (root / "var/log").mkdir(parents=True)
    calls = []
    monkeypatch.setattr(platform, "run", lambda command: calls.append(command) or "")
    platform.prepare_access_log(os.getuid(), os.getgid())
    log = root / "var/log/sudo-production/access.log"
    log.write_text("retain anonymous traffic measurements\n")
    platform.prepare_access_log(os.getuid(), os.getgid())
    assert log.read_text() == "retain anonymous traffic measurements\n"
    assert stat.S_IMODE(log.stat().st_mode) == 0o640
    assert calls[-1][:4] == ["setfacl", "--no-mask", "-m", "u:www-data:--x"]
    log.chmod(0o666)
    with pytest.raises(platform.PlatformError, match="unsafe_production_access_log"):
        platform.prepare_access_log(os.getuid(), os.getgid())


def test_maintenance_gate_requires_the_enabled_link_and_exact_template(posix_tree, monkeypatch):
    root, _ = posix_tree
    source = root / "source"
    source.mkdir()
    (source / "nginx-production-maintenance.conf").write_bytes(b"maintenance fixture")
    monkeypatch.setattr(platform, "SOURCE", source)
    available = root / "etc/nginx/sites-available/sudo-production"
    enabled = root / "etc/nginx/sites-enabled/sudo-production"
    available.parent.mkdir(parents=True)
    enabled.parent.mkdir(parents=True)
    available.write_bytes(b"maintenance fixture")
    enabled.symlink_to(available)
    monkeypatch.setattr(platform, "run", lambda _: "")
    platform.maintenance_gate()
    enabled.unlink()
    enabled.symlink_to(source / "nginx-production-maintenance.conf")
    with pytest.raises(platform.PlatformError, match="maintenance_gate_link_required"):
        platform.maintenance_gate()
