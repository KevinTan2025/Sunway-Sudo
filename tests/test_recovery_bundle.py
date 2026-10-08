import base64
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend" / "src"))
spec = importlib.util.spec_from_file_location(
    "recovery_bundle", ROOT / "scripts" / "recovery_bundle.py"
)
recovery = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = recovery
spec.loader.exec_module(recovery)

from sudo_mirror.database import initialize
from sudo_mirror.queue import Queue

COMMIT = "a" * 40
RELEASE = "ubuntu-22.04-server-amd64"


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "state.sqlite3"
    initialize(path)
    return path


@pytest.fixture
def contents(database):
    return {
        "state.sqlite3": database.read_bytes(),
        "app.env": (ROOT / "deploy/app.env.example").read_bytes(),
        "iso.toml": (ROOT / "deploy/iso-development.toml").read_bytes(),
        "basic-auth": b"fixture:$2y$05$" + b"A" * 53 + b"\n",
    }


@pytest.fixture
def archive(tmp_path, contents):
    path = tmp_path / "bundle.tar"
    recovery.create_archive(
        path, contents, "ci-reduced", COMMIT, {"packages": 6, "releases": 9, "jobs": 0, "alerts": 0}
    )
    return path


def rewrite_archive(path, *, member_change=None, extra=None):
    with tarfile.open(path, "r:") as original:
        members = [(item, original.extractfile(item).read()) for item in original]
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as output:
        for member, data in members:
            if member_change:
                member, data = member_change(member, data)
            output.addfile(member, io.BytesIO(data) if member.isreg() else None)
        if extra:
            member, data = extra
            output.addfile(member, io.BytesIO(data) if member.isreg() else None)


def test_archive_roundtrip_preserves_only_allowlisted_bytes(archive, contents):
    manifest, restored = recovery.validate_archive(archive, "ci-reduced", COMMIT)
    assert restored == contents
    assert manifest["schema_version"] == 5
    assert "without_cached_or_published_content" in manifest["scope"]


@pytest.mark.parametrize("name", ["../escape", "/etc/shadow", "secret/key", "manifest.json"])
def test_archive_rejects_traversal_unknown_and_duplicate_members(archive, name):
    member = tarfile.TarInfo(name)
    member.size = 1
    rewrite_archive(archive, extra=(member, b"x"))
    with pytest.raises(recovery.RecoveryError, match="unsafe_archive_member"):
        recovery.validate_archive(archive, "ci-reduced", COMMIT)


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE])
def test_archive_rejects_links_and_special_files(archive, kind):
    def mutate(member, data):
        if member.name == "basic-auth":
            member.type, member.size, member.linkname = kind, 0, "/etc/shadow"
        return member, data

    rewrite_archive(archive, member_change=mutate)
    with pytest.raises(recovery.RecoveryError, match="unsafe_archive_member"):
        recovery.validate_archive(archive, "ci-reduced", COMMIT)


def test_archive_rejects_content_changed_after_manifest(archive):
    def mutate(member, data):
        return member, data.replace(
            b"fixture:", b"changed:", 1
        ) if member.name == "basic-auth" else data

    rewrite_archive(archive, member_change=mutate)
    with pytest.raises(recovery.RecoveryError, match="bundle_content_hash_mismatch"):
        recovery.validate_archive(archive, "ci-reduced", COMMIT)


@pytest.mark.parametrize(
    "profile,commit",
    [("development", COMMIT), ("mirror-development", COMMIT), ("ci-reduced", "b" * 40)],
)
def test_archive_does_not_cross_profile_or_release(archive, profile, commit):
    with pytest.raises(recovery.RecoveryError, match="bundle_identity_mismatch"):
        recovery.validate_archive(archive, profile, commit)


@pytest.mark.parametrize("source", ["development", "mirror-development"])
def test_real_host_archive_identity_is_not_remapped(contents, tmp_path, source):
    path = tmp_path / "source.tar"
    created = recovery.create_archive(path, contents, source, COMMIT, {})
    original = path.read_bytes()
    manifest, restored = recovery.validate_archive(path, source, COMMIT)
    assert manifest == created
    assert manifest["profile"] == source
    assert manifest["commit"] == COMMIT
    assert restored == contents
    other = "mirror-development" if source == "development" else "development"
    for target, commit in ((other, COMMIT), ("ci-reduced", COMMIT), (source, "b" * 40)):
        with pytest.raises(recovery.RecoveryError, match="bundle_identity_mismatch"):
            recovery.validate_archive(path, target, commit)
    assert path.read_bytes() == original


def test_mirror_host_uses_exact_shared_validator_and_installed_commit(monkeypatch):
    runtime_profile = recovery.load_runtime_profile()
    assert Path(runtime_profile.__file__).resolve() == ROOT / "deploy" / "runtime_profile.py"
    calls = []
    monkeypatch.setattr(runtime_profile, "validate_profile", lambda *args: calls.append(args))
    monkeypatch.setattr(recovery, "load_runtime_profile", lambda: runtime_profile)
    recovery.verify_host("mirror-development", COMMIT)
    assert calls == [("mirror-development", COMMIT)]


@pytest.mark.parametrize("commit", [None, "", "main", "a" * 39, "A" * 40])
def test_mirror_recovery_cannot_use_shared_preinstall_commit_semantics(monkeypatch, commit):
    monkeypatch.setattr(
        recovery, "load_runtime_profile", lambda: pytest.fail("missing installed commit")
    )
    with pytest.raises(recovery.RecoveryError, match="full_commit_required"):
        recovery.verify_host("mirror-development", commit)


@pytest.mark.parametrize("profile", ["development", "ci-reduced"])
def test_legacy_host_guard_does_not_switch_to_new_target_validator(monkeypatch, profile):
    monkeypatch.setattr(
        recovery, "load_runtime_profile", lambda: pytest.fail("legacy profile was remapped")
    )
    monkeypatch.setattr(recovery, "os", SimpleNamespace(name="nt"))
    with pytest.raises(recovery.RecoveryError, match="root_linux_required"):
        recovery.verify_host(profile, COMMIT)


@pytest.mark.parametrize("operation", ["export", "restore", "rollback-interrupted"])
@pytest.mark.parametrize(
    "reason,reported",
    [
        ("mirror_host_identity_invalid", "mirror_host_identity_invalid"),
        ("installed_commit_mismatch", "installed_commit_mismatch"),
        ("SECRET /private/path 89.23.82.43", "recovery_operation_failed"),
    ],
)
def test_mirror_identity_failure_precedes_recovery_mutations(
    monkeypatch, tmp_path, capsys, operation, reason, reported
):
    class ProfileError(RuntimeError):
        pass

    calls = []

    def refuse(profile, commit):
        calls.append((profile, commit))
        raise ProfileError(reason)

    monkeypatch.setattr(
        recovery,
        "load_runtime_profile",
        lambda: SimpleNamespace(validate_profile=refuse, ProfileError=ProfileError),
    )
    for name in ("operation_lock", "unit_states", "stop_units", "atomic_write", "age_transform"):
        monkeypatch.setattr(
            recovery, name, lambda *a, **k: pytest.fail("mutation before host validation")
        )
    arguments = ["recovery_bundle.py", operation, "--profile", "mirror-development"]
    if operation == "restore":
        arguments += [
            "--expected-commit",
            COMMIT,
            "--expected-sha256",
            "a" * 64,
            "--identity",
            str(tmp_path / "absent-identity"),
            "--bundle",
            str(tmp_path / "absent-bundle"),
            "--confirm-empty-state",
        ]
    else:
        arguments += ["--commit", COMMIT]
        if operation == "export":
            arguments += ["--recipient", "age1" + "a" * 58, "--output", str(tmp_path / "new.age")]
    monkeypatch.setattr(sys, "argv", arguments)
    assert recovery.main() == 1
    assert calls == [("mirror-development", COMMIT)]
    assert list(tmp_path.iterdir()) == []
    assert json.loads(capsys.readouterr().out) == {
        "operation": operation,
        "result": "failed",
        "reason": reported,
    }


@pytest.mark.parametrize("operation", ["export", "restore", "rollback-interrupted"])
def test_recovery_cli_still_requires_an_explicit_source_profile(monkeypatch, capsys, operation):
    monkeypatch.setattr(sys, "argv", ["recovery_bundle.py", operation])
    with pytest.raises(SystemExit) as error:
        recovery.main()
    assert error.value.code == 2
    assert "--profile" in capsys.readouterr().err


def test_archive_member_size_is_bounded_before_read(archive, monkeypatch):
    monkeypatch.setattr(recovery, "DATABASE_LIMIT", 10)
    with pytest.raises(recovery.RecoveryError, match="archive_member_limit_exceeded"):
        recovery.validate_archive(archive, "ci-reduced", COMMIT)


def test_archive_requires_both_grafana_recovery_credentials(contents, tmp_path):
    contents["grafana-admin-password"] = b"confidential-fixture-secret"
    with pytest.raises(recovery.RecoveryError, match="grafana_credentials_incomplete"):
        recovery.create_archive(tmp_path / "bad.tar", contents, "ci-reduced", COMMIT, {})


def management_contents(profile="ci-reduced"):
    private = base64.b64encode(b"p" * 32).decode()
    public = base64.b64encode(b"q" * 32).decode()
    wireguard = (
        "[Interface]\nAddress = 10.204.43.1/30\nListenPort = 51843\n"
        f"PrivateKey = {private}\nMTU = 1420\n\n[Peer]\nPublicKey = {public}\n"
        "AllowedIPs = 10.204.43.2/32\n"
    ).encode()
    policy = (
        "# Managed SUDO management access\n"
        + (
            "Port 22\nPort 2222\n"
            "AllowUsers root@10.204.43.2/32 sudo-dev@10.204.43.2/32 sudo-deploy\n"
            "Match LocalPort 22\n    DenyUsers root sudo-dev\nMatch all\n"
            if profile in {"development", "mirror-development"}
            else "AllowUsers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\n"
        )
    ).encode()
    return {"management-wireguard": wireguard, "management-ssh": policy}


@pytest.mark.parametrize("profile", ["development", "mirror-development", "ci-reduced"])
@pytest.mark.parametrize("restricted", [False, True])
def test_archive_preserves_optional_prepared_or_restricted_management(
    contents, tmp_path, profile, restricted
):
    management = management_contents(profile)
    if not restricted:
        management.pop("management-ssh")
    contents.update(management)
    path = tmp_path / "management.tar"
    recovery.create_archive(path, contents, profile, COMMIT, {})
    manifest, restored = recovery.validate_archive(path, profile, COMMIT)
    assert restored == contents
    for name, value in management.items():
        assert manifest["files"][name]["sha256"] == hashlib.sha256(value).hexdigest()
        assert recovery.ENTRIES[name].mode == 0o600
        assert recovery.ENTRIES[name].user == recovery.ENTRIES[name].group == "root"


def test_ssh_management_policy_without_wireguard_is_not_recoverable(contents, tmp_path):
    contents["management-ssh"] = management_contents()["management-ssh"]
    with pytest.raises(recovery.RecoveryError, match="management_configuration_incomplete"):
        recovery.create_archive(tmp_path / "incomplete.tar", contents, "ci-reduced", COMMIT, {})


@pytest.mark.parametrize(
    "old,new",
    [
        (b"MTU = 1420", b"MTU = 1420\nPostUp = arbitrary-command"),
        (b"AllowedIPs = 10.204.43.2/32", b"AllowedIPs = 0.0.0.0/0"),
        (b"Address = 10.204.43.1/30", b"Address = 10.204.43.1/24"),
        (b"ListenPort = 51843", b"ListenPort = 22"),
        (b"[Peer]", b"[DEFAULT]\nDNS = arbitrary\n[Peer]"),
        (b"MTU = 1420", b"MTU = 1420\nMTU = 1280"),
        (base64.b64encode(b"p" * 32), base64.b64encode(bytes(32))),
        (base64.b64encode(b"q" * 32), b"noncanonical-key"),
    ],
)
def test_management_recovery_rejects_hooks_scope_changes_and_invalid_keys(contents, old, new):
    contents.update(management_contents())
    contents["management-wireguard"] = contents["management-wireguard"].replace(old, new)
    with pytest.raises(recovery.RecoveryError, match="management_configuration_invalid"):
        recovery.validate_configuration(contents, "ci-reduced")


@pytest.mark.parametrize("profile", ["development", "mirror-development", "ci-reduced"])
@pytest.mark.parametrize("change", ["wildcard_user", "command_hook", "other_profile"])
def test_management_recovery_rejects_unsafe_or_cross_profile_ssh_policy(contents, profile, change):
    contents.update(management_contents(profile))
    if change == "wildcard_user":
        contents["management-ssh"] = contents["management-ssh"].replace(b"root@", b"root *@", 1)
    elif change == "command_hook":
        contents["management-ssh"] += b"AuthorizedKeysCommand /tmp/program\n"
    else:
        other = "development" if profile == "ci-reduced" else "ci-reduced"
        contents["management-ssh"] = management_contents(other)["management-ssh"]
    with pytest.raises(recovery.RecoveryError, match="management_ssh_policy_invalid"):
        recovery.validate_configuration(contents, profile)


def test_archive_management_file_tampering_is_rejected_before_restore(contents, tmp_path):
    contents.update(management_contents())
    path = tmp_path / "management.tar"
    recovery.create_archive(path, contents, "ci-reduced", COMMIT, {})

    def mutate(member, data):
        if member.name == "management-wireguard":
            data = data.replace(base64.b64encode(b"p" * 32), base64.b64encode(b"r" * 32))
        return member, data

    rewrite_archive(path, member_change=mutate)
    with pytest.raises(recovery.RecoveryError, match="bundle_content_hash_mismatch"):
        recovery.validate_archive(path, "ci-reduced", COMMIT)


@pytest.mark.parametrize(
    "binary", ["/tmp/program", "/usr/local/bin/rsync", "/usr/bin/../bin/rsync", "rsync"]
)
def test_recovery_rejects_changed_rsync_executable(contents, binary):
    contents["iso.toml"] = f'rsync_binary = "{binary}"\n'.encode() + contents["iso.toml"]
    with pytest.raises(recovery.RecoveryError, match="iso_configuration_paths_invalid"):
        recovery.validate_configuration(contents, "ci-reduced")


def test_recovery_accepts_only_exact_optional_rsync_path(contents, tmp_path):
    contents["iso.toml"] = b'rsync_binary = "/usr/bin/rsync"\n' + contents["iso.toml"]
    path = tmp_path / "rsync.tar"
    recovery.create_archive(path, contents, "ci-reduced", COMMIT, {})
    _, restored = recovery.validate_archive(path, "ci-reduced", COMMIT)
    assert restored["iso.toml"] == contents["iso.toml"]


@pytest.mark.parametrize(
    "replacement", [b"SUDO_DB_PATH=/tmp/elsewhere", b"SUDO_TRUST_PROXY_AUTH=0"]
)
def test_configuration_cannot_redirect_state_or_disable_proxy_boundary(contents, replacement):
    key = replacement.partition(b"=")[0]
    contents["app.env"] = b"\n".join(
        replacement if line.startswith(key + b"=") else line
        for line in contents["app.env"].splitlines()
    )
    with pytest.raises(recovery.RecoveryError, match="application_configuration_invalid"):
        recovery.validate_configuration(contents, "ci-reduced")


def test_configuration_accepts_explicit_storage_requirements(contents):
    contents["app.env"] += b"\nSUDO_ISO_STORAGE_REQUIRED=1\nSUDO_APT_STORAGE_REQUIRED=1\n"
    recovery.validate_configuration(contents, "ci-reduced")


@pytest.mark.parametrize("interfaces", ["", "enp1s0", "eth0,eth1"])
def test_configuration_accepts_bounded_network_interface_selection(contents, interfaces):
    contents["app.env"] += f"\nSUDO_NETWORK_INTERFACES={interfaces}\n".encode()
    recovery.validate_configuration(contents, "development")


@pytest.mark.parametrize(
    "interfaces",
    [
        "lo",
        "eth0,lo",
        "eth0,eth0",
        "eth0,",
        "../eth0",
        "https://example.invalid",
        "x" * 16,
        ",".join(f"eth{i}" for i in range(9)),
    ],
)
def test_configuration_rejects_invalid_or_double_counted_network_sources(contents, interfaces):
    contents["app.env"] += f"\nSUDO_NETWORK_INTERFACES={interfaces}\n".encode()
    with pytest.raises(recovery.RecoveryError, match="application_configuration_invalid"):
        recovery.validate_configuration(contents, "development")


def test_configuration_rejects_arbitrary_transfer_executable(contents):
    contents["iso.toml"] = contents["iso.toml"].replace(b"/usr/bin/curl", b"/tmp/program")
    with pytest.raises(recovery.RecoveryError, match="iso_configuration_paths_invalid"):
        recovery.validate_configuration(contents, "ci-reduced")


def test_configuration_accepts_existing_probe_sha512_crypt(contents):
    contents["basic-auth"] += b"sudo-probe:$6$saltsaltsaltsalt$" + b"A" * 86 + b"\n"
    recovery.validate_configuration(contents, "development")
    contents["basic-auth"] = b"sudo-probe:$6$rounds=10000$salt$" + b"A" * 86 + b"\n"
    recovery.validate_configuration(contents, "development")
    contents["basic-auth"] = b"sudo-probe:$6$rounds=9999999$salt$" + b"A" * 86 + b"\n"
    with pytest.raises(recovery.RecoveryError, match="basic_auth_configuration_invalid"):
        recovery.validate_configuration(contents, "development")


@pytest.mark.parametrize("profile", ["development", "mirror-development"])
def test_development_configuration_cannot_restore_fixture_trust(contents, profile):
    contents["iso.toml"] = contents["iso.toml"].replace(b"fixture = false", b"fixture = true")
    with pytest.raises(recovery.RecoveryError, match="iso_fixture_profile_invalid"):
        recovery.validate_configuration(contents, profile)


def test_snapshot_includes_committed_wal_data(database, tmp_path):
    live = sqlite3.connect(database)
    try:
        live.execute("PRAGMA journal_mode=WAL")
        live.execute("PRAGMA wal_autocheckpoint=0")
        live.execute(
            "INSERT INTO alerts(fingerprint,severity,code,first_seen,last_seen,subject,provenance) VALUES ('fixture','warning','disk_low',1,2,'system-storage','fixture')"
        )
        live.commit()
        assert Path(str(database) + "-wal").stat().st_size > 0
        destination = tmp_path / "snapshot.sqlite3"
        result = recovery.snapshot_database(database, destination)
        assert result["alerts"] == 1
        with sqlite3.connect(destination) as copied:
            assert copied.execute("SELECT fingerprint FROM alerts").fetchone()[0] == "fixture"
    finally:
        live.close()


@pytest.mark.parametrize("corruption", ["schema", "foreign_key", "trigger"])
def test_database_validation_rejects_incompatible_or_executable_state(database, corruption):
    with sqlite3.connect(database) as connection:
        if corruption == "schema":
            connection.execute("PRAGMA user_version=999")
        elif corruption == "foreign_key":
            connection.execute(
                "INSERT INTO alert_events(alert_id,event,occurred_at) VALUES(900,'raised',1)"
            )
        else:
            connection.execute(
                "CREATE TRIGGER hostile AFTER INSERT ON packages BEGIN DELETE FROM alerts; END;"
            )
    with pytest.raises(recovery.RecoveryError):
        recovery.validate_database(database)


def test_restore_keeps_queue_and_alert_history_but_requires_new_observations(database):
    queue = Queue(database)
    first = queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=10)
    first_lease = queue.claim("fixture", now=11)
    queue.complete(first.job_id, first_lease["lease_token"], now=12)
    running = queue.enqueue("debian-12-dvd-1-amd64", "b" * 64, provenance="fixture", now=13)
    lease = queue.claim("fixture", now=14)
    queued = queue.enqueue("debian-13-dvd-1-amd64", "c" * 64, provenance="fixture", now=15)
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE packages SET health='available',last_check=20")
        connection.execute(
            "UPDATE releases SET state='UP_TO_DATE',verified_at=20,published_at=20,bytes=10,download_url='https://dev.sudo.kevin.moe/iso/fixture.iso',published_fingerprint=? WHERE id=?",
            ("a" * 64, RELEASE),
        )
        connection.execute(
            "INSERT INTO alerts(fingerprint,severity,code,first_seen,last_seen,subject,provenance,acknowledged_at,acknowledged_by) VALUES ('fixture','warning','disk_low',1,2,'system-storage','fixture',3,'operator')"
        )
        alert = connection.execute("SELECT id FROM alerts").fetchone()[0]
        connection.execute(
            "INSERT INTO alert_events(alert_id,event,occurred_at,actor) VALUES(?,'acknowledged',3,'operator')",
            (alert,),
        )
        connection.execute("INSERT INTO runtime_snapshots VALUES('metrics',20,'{}')")
    result = recovery.normalize_restored_database(database)
    assert result["jobs"] == 3 and result["alerts"] == 1
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT DISTINCT health,last_check FROM packages").fetchall() == [
            ("unknown", None)
        ]
        assert connection.execute(
            "SELECT state,download_url,verified_at,published_at,bytes FROM releases WHERE id=?",
            (RELEASE,),
        ).fetchone() == ("unknown", None, None, None, None)
        assert connection.execute("SELECT count(*) FROM runtime_snapshots").fetchone()[0] == 0
        assert connection.execute(
            "SELECT acknowledged_at,acknowledged_by FROM alerts"
        ).fetchone() == (3, "operator")
        assert connection.execute("SELECT count(*) FROM alert_events").fetchone()[0] == 1
    jobs = {item["id"]: item for item in queue.list_jobs()}
    assert jobs[first.job_id]["state"] == "superseded"
    assert jobs[queued.job_id]["state"] == "queued"
    assert jobs[running.job_id]["lease_expires_at"] == 0
    assert queue.recover_expired(now=30) == 1
    with pytest.raises(Exception, match="lease"):
        queue.heartbeat(running.job_id, lease["lease_token"], now=31)
    assert Queue(database).claim("new-host", now=32)["id"] == queued.job_id


@pytest.mark.parametrize("version", [4, 6])
def test_recovery_refuses_older_or_newer_schema_instead_of_silent_upgrade(database, version):
    with sqlite3.connect(database) as connection:
        connection.execute(f"PRAGMA user_version={version}")
    with pytest.raises(recovery.RecoveryError, match="database_schema_unsupported"):
        recovery.normalize_restored_database(database)
    with sqlite3.connect(database) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == version


def test_restore_preserves_sampled_network_history_but_discards_host_baseline(database):
    with sqlite3.connect(database) as connection:
        connection.execute(
            "INSERT INTO network_daily(day,samples,covered_seconds,coverage_start,coverage_end,"
            "peak_egress,peak_ingress,reasons) VALUES('2026-10-01',2,120,100,220,1000.5,2000.25,'[]')"
        )
        connection.execute(
            "INSERT INTO network_baseline(id,last_attempt,state,sampled_at,monotonic_at,boot_time,"
            "boot_id,interfaces,counters,last_sample_at) VALUES(1,220,'observed',220,120,100,"
            "'00000000-0000-4000-8000-000000000001',"
            '\'["eth0"]\',\'{"eth0":{"rx":240000,"tx":120000}}\',220)'
        )
        daily = connection.execute("SELECT * FROM network_daily").fetchall()
    recovery.normalize_restored_database(database)
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT * FROM network_daily").fetchall() == daily
        assert connection.execute("SELECT * FROM network_baseline").fetchall() == []


def test_restore_preserves_daily_history_and_baselines_each_source_once(database, tmp_path):
    from sudo_mirror.database import connect
    from sudo_mirror.rollups import history, save_with_rollups
    from sudo_mirror.timestamps import utc

    now = 1790942400.0  # 2026-10-02, a fixed fixture clock
    paths = {name: tmp_path / (name + ".log") for name in ("nginx-apt", "nginx-iso", "acng")}
    record = lambda amount, at: f"{utc(at)} GET 200 {amount} 0.1\n".encode()
    paths["nginx-apt"].write_bytes(record(100, now))
    paths["nginx-iso"].write_bytes(record(200, now))
    paths["acng"].write_bytes(f"{int(now)}|I|10\n".encode())
    save_with_rollups(database, {"generated_at": now}, paths)
    recovery.normalize_restored_database(database)
    with connect(database) as connection:
        document = history(connection, now=now)
        assert document["summary"]["download_bytes"] == 300
        assert document["summary"]["peak_completed_bytes_per_second"] is None
        assert document["collector"]["state"] == "not_configured"
        assert connection.execute("SELECT count(*) FROM metric_cursors").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM metric_peak_buckets").fetchone()[0] == 0
        assert tuple(
            connection.execute(
                "SELECT last_collected,sealed_before,recovery_pending FROM metric_rollup_state"
            ).fetchone()
        ) == (None, None, 1)
    # The absent source must retain its recovery requirement while another
    # source continues counting fresh records after its own successful baseline.
    old_iso = paths["nginx-iso"].read_bytes()
    paths["nginx-iso"].unlink()
    save_with_rollups(database, {"generated_at": now + 1}, paths)
    with paths["nginx-apt"].open("ab") as stream:
        stream.write(record(7, now + 2))
    save_with_rollups(database, {"generated_at": now + 3}, paths)
    paths["nginx-iso"].write_bytes(old_iso)
    save_with_rollups(database, {"generated_at": now + 4}, paths)
    with paths["nginx-iso"].open("ab") as stream:
        stream.write(record(9, now + 5))
    save_with_rollups(database, {"generated_at": now + 6}, paths)
    with connect(database) as connection:
        document = history(connection, now=now + 6)
        assert document["summary"]["download_bytes"] == 316
        assert (
            "recovery_gap"
            in next(day for day in document["days"] if day["download_bytes"])["reasons"]
        )
        assert (
            connection.execute("SELECT recovery_pending FROM metric_rollup_state").fetchone()[0]
            == 0
        )


def test_read_regular_refuses_symlink(tmp_path):
    target, link = tmp_path / "target", tmp_path / "link"
    target.write_text("not a bundle")
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("OS does not permit test symlinks")
    with pytest.raises(recovery.RecoveryError, match="unsafe_regular_file"):
        recovery.read_regular(link, 100)


@pytest.fixture
def installation(tmp_path, monkeypatch):
    base = tmp_path / "operation"
    base.mkdir(mode=0o700)
    destinations = tmp_path / "destinations"
    destinations.mkdir()
    entries = {
        name: replace(entry, path=str(destinations / name))
        for name, entry in recovery.ENTRIES.items()
    }
    monkeypatch.setattr(recovery, "BASE", base)
    monkeypatch.setattr(recovery, "ENTRIES", entries)
    monkeypatch.setattr(recovery, "DATABASE", Path(entries["state.sqlite3"].path))
    monkeypatch.setattr(recovery, "owner", lambda entry: (0, 0))
    if os.name != "posix":
        monkeypatch.setattr(os, "fchmod", lambda fd, mode: None, raising=False)
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None, raising=False)
        # Windows tests validate file transaction behavior; Linux VM verifies ownership.
        original = recovery.read_regular
        monkeypatch.setattr(
            recovery, "read_regular", lambda path, limit, **kw: original(path, limit)
        )
        monkeypatch.setattr(recovery, "private_directory", lambda path: None)
    elif os.geteuid() != 0:
        monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: None)
        original = recovery.read_regular
        monkeypatch.setattr(
            recovery, "read_regular", lambda path, limit, **kw: original(path, limit)
        )
        monkeypatch.setattr(recovery, "private_directory", lambda path: None)
    return base, destinations


def test_restore_transaction_installs_database_last_and_refuses_overwrite(
    installation, contents, monkeypatch
):
    base, destination = installation
    operations = []
    original = recovery.atomic_write

    def observed(path, *args, **kwargs):
        if path.parent == destination:
            operations.append(path.name)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(recovery, "atomic_write", observed)
    recovery.install_transaction(contents)
    assert operations[-1] == "state.sqlite3"
    assert all((destination / name).read_bytes() == content for name, content in contents.items())
    assert not (base / "pending").exists() and not (base / "incomplete").exists()
    with pytest.raises(recovery.RecoveryError, match="destination_database_not_empty"):
        recovery.install_transaction(contents)


@pytest.mark.parametrize("fail_after", ["basic-auth", "state.sqlite3"])
def test_restore_failure_rolls_back_all_configurations_and_database(
    installation, contents, monkeypatch, fail_after
):
    base, destination = installation
    before = {"app.env": b"old app configuration", "basic-auth": b"old auth configuration"}
    for name, content in before.items():
        (destination / name).write_bytes(content)
    original = recovery.atomic_write
    failed = False

    def fail_once(path, *args, **kwargs):
        nonlocal failed
        original(path, *args, **kwargs)
        if path.parent == destination and path.name == fail_after and not failed:
            failed = True
            raise OSError("controlled test failure")

    monkeypatch.setattr(recovery, "atomic_write", fail_once)
    with pytest.raises(OSError, match="controlled test failure"):
        recovery.install_transaction(contents)
    assert {path.name: path.read_bytes() for path in destination.iterdir()} == before
    assert not (base / "incomplete").exists() and not (base / "pending").exists()


def test_interrupted_restore_retains_guard_then_next_process_can_rollback(
    installation, contents, monkeypatch
):
    base, destination = installation
    (destination / "app.env").write_bytes(b"old state")
    original_write, original_rollback = recovery.atomic_write, recovery.rollback_pending

    def crash_after_install(path, *args, **kwargs):
        original_write(path, *args, **kwargs)
        if path == destination / "state.sqlite3":
            raise OSError("interrupted after DB installation")

    def cannot_rollback():
        raise OSError("simulated unavailable process")

    monkeypatch.setattr(recovery, "atomic_write", crash_after_install)
    monkeypatch.setattr(recovery, "rollback_pending", cannot_rollback)
    with pytest.raises(OSError):
        recovery.install_transaction(contents)
    assert (base / "incomplete").is_file()
    monkeypatch.setattr(recovery, "atomic_write", original_write)
    monkeypatch.setattr(recovery, "rollback_pending", original_rollback)
    assert recovery.rollback_pending() is True
    assert {path.name: path.read_bytes() for path in destination.iterdir()} == {
        "app.env": b"old state"
    }
    assert not (base / "incomplete").exists()


def test_corrupt_rollback_material_keeps_guard_and_does_not_restore_partial_files(
    installation, contents, monkeypatch
):
    base, destination = installation
    (destination / "app.env").write_bytes(b"old state")
    original_write, original_rollback = recovery.atomic_write, recovery.rollback_pending

    def fail(path, *args, **kwargs):
        original_write(path, *args, **kwargs)
        if path == destination / "state.sqlite3":
            raise OSError("controlled crash")

    monkeypatch.setattr(recovery, "atomic_write", fail)
    monkeypatch.setattr(
        recovery, "rollback_pending", lambda: (_ for _ in ()).throw(OSError("crash"))
    )
    with pytest.raises(OSError):
        recovery.install_transaction(contents)
    monkeypatch.setattr(recovery, "rollback_pending", original_rollback)
    (base / "pending" / "app.env").write_bytes(b"corrupted")
    before = {path.name: path.read_bytes() for path in destination.iterdir()}
    with pytest.raises(recovery.RecoveryError, match="rollback_hash_invalid"):
        recovery.rollback_pending()
    assert {path.name: path.read_bytes() for path in destination.iterdir()} == before
    assert (base / "incomplete").exists()


@pytest.mark.parametrize(
    "stage", ["before_journal", "after_database", "during_cleanup", "rollback_cleanup"]
)
def test_real_process_exit_at_restore_boundaries_is_recoverable(installation, archive, stage):
    base, destination = installation
    (destination / "app.env").write_bytes(b"original app configuration")
    child = r"""
import importlib.util, json, os, sys
from pathlib import Path
from dataclasses import replace
source, base, destination, archive, stage = sys.argv[1:]
spec = importlib.util.spec_from_file_location('recovery_bundle', source)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
module.BASE = Path(base)
module.ENTRIES = {name: replace(entry, path=str(Path(destination) / name)) for name, entry in module.ENTRIES.items()}
module.DATABASE = Path(destination) / 'state.sqlite3'
module.owner = lambda entry: (0, 0)
if os.name != 'posix' or os.geteuid() != 0:
    os.fchown = lambda *args: None
    if os.name != 'posix': os.fchmod = lambda *args: None
    read = module.read_regular
    module.read_regular = lambda path, limit, **kw: read(path, limit)
    module.private_directory = lambda path: None
_, contents = module.validate_archive(Path(archive), 'ci-reduced', 'a' * 40)
write = module.atomic_write
def interrupt(path, *args, **kwargs):
    if stage == 'before_journal' and path.name == 'journal.json': os._exit(91)
    write(path, *args, **kwargs)
    if stage == 'after_database' and path == module.DATABASE: os._exit(91)
module.atomic_write = interrupt
unlink = Path.unlink
def interrupt_cleanup(path, *args, **kwargs):
    result = unlink(path, *args, **kwargs)
    if stage == 'during_cleanup' and path.name == 'journal.json': os._exit(91)
    if stage == 'rollback_cleanup' and path == module.BASE / 'pending' / 'app.env': os._exit(91)
    return result
Path.unlink = interrupt_cleanup
if stage == 'rollback_cleanup': module.rollback_pending()
else: module.install_transaction(contents)
raise RuntimeError('injection was not reached')
"""
    command = [
        sys.executable,
        "-c",
        child,
        str(ROOT / "scripts/recovery_bundle.py"),
        str(base),
        str(destination),
        str(archive),
    ]
    result = subprocess.run(
        [*command, "after_database" if stage == "rollback_cleanup" else stage],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 91, result.stderr
    if stage == "rollback_cleanup":
        result = subprocess.run([*command, stage], capture_output=True, text=True)
        assert result.returncode == 91, result.stderr
    recovery.rollback_pending()
    if stage == "during_cleanup":
        assert (destination / "state.sqlite3").exists()
        assert recovery.validate_database(destination / "state.sqlite3")["releases"] == 9
    else:
        assert {path.name: path.read_bytes() for path in destination.iterdir()} == {
            "app.env": b"original app configuration"
        }
    assert not (base / "incomplete").exists() and not (base / "pending").exists()


def test_unrecognized_preparation_residue_is_not_deleted(installation):
    base, _ = installation
    pending = base / "pending"
    pending.mkdir()
    (pending / "unrelated-file").write_bytes(b"preserve")
    with pytest.raises(recovery.RecoveryError, match="unexpected_recovery_residue"):
        recovery.rollback_pending()
    assert (pending / "unrelated-file").read_bytes() == b"preserve"


def test_unit_inventory_distinguishes_missing_and_unknown(monkeypatch):
    monkeypatch.setattr(recovery, "UNITS", ("missing.service", "sudo-api.service"))

    def show(arguments, **kwargs):
        missing = arguments[2] == "missing.service"
        return subprocess.CompletedProcess(
            arguments,
            4 if missing else 0,
            "LoadState=not-found\nActiveState=inactive\n"
            if missing
            else "LoadState=loaded\nActiveState=active\n",
        )

    monkeypatch.setattr(subprocess, "run", show)
    assert recovery.unit_states() == {"sudo-api.service": True}
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess([], 1, ""))
    with pytest.raises(recovery.RecoveryError, match="unit_state_unknown"):
        recovery.unit_states()


def test_main_reports_only_safe_error_codes(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "recovery_bundle.py",
            "export",
            "--profile",
            "ci-reduced",
            "--commit",
            COMMIT,
            "--recipient",
            "age1" + "a" * 58,
            "--output",
            str(tmp_path / "never-created.age"),
        ],
    )
    monkeypatch.setattr(
        recovery,
        "export_bundle",
        lambda _: (_ for _ in ()).throw(OSError("SECRET /private/path 127.0.0.9")),
    )
    assert recovery.main() == 1
    assert json.loads(capsys.readouterr().out) == {
        "operation": "export",
        "result": "failed",
        "reason": "recovery_operation_failed",
    }


def test_real_age_roundtrip_wrong_identity_and_ciphertext_tamper(archive, tmp_path):
    binary = os.environ.get("SUDO_TEST_AGE") or shutil.which("age")
    keygen = os.environ.get("SUDO_TEST_AGE_KEYGEN") or shutil.which("age-keygen")
    if not binary or not keygen:
        pytest.skip("Install age/age-keygen for the real cryptographic integration test")
    identity = tmp_path / "identity"
    subprocess.run([keygen, "-o", str(identity)], check=True, capture_output=True)
    public = subprocess.run(
        [keygen, "-y", str(identity)], check=True, capture_output=True, text=True
    ).stdout.strip()
    ciphertext = tmp_path / "backup.age"
    recovery.age_transform(archive, ciphertext, recipient=public, binary=binary)
    assert (
        b"fixture:" not in ciphertext.read_bytes()
        and b"SUDO_DB_PATH" not in ciphertext.read_bytes()
    )
    plaintext = tmp_path / "restored.tar"
    recovery.age_transform(ciphertext, plaintext, identity=identity, binary=binary)
    assert plaintext.read_bytes() == archive.read_bytes()
    wrong = tmp_path / "wrong-key"
    subprocess.run([keygen, "-o", str(wrong)], check=True, capture_output=True)
    with pytest.raises(recovery.RecoveryError, match="age_operation_failed"):
        recovery.age_transform(ciphertext, tmp_path / "wrong-output", identity=wrong, binary=binary)
    assert not (tmp_path / "wrong-output").exists()
    corrupt = bytearray(ciphertext.read_bytes())
    corrupt[-10] ^= 1
    ciphertext.write_bytes(corrupt)
    with pytest.raises(recovery.RecoveryError, match="age_operation_failed"):
        recovery.age_transform(
            ciphertext, tmp_path / "corrupt-output", identity=identity, binary=binary
        )
    assert not (tmp_path / "corrupt-output").exists()


def fixture_module():
    spec = importlib.util.spec_from_file_location(
        "ci_recovery_fixture", ROOT / "scripts/ci_recovery_fixture.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_guest_evidence_helper_checks_real_queue_and_history(database):
    fixture = fixture_module()
    expected = fixture.seed_database(database)
    assert expected["counts"]["jobs"] == 3 and expected["counts"]["alerts"] == 1
    recovery.normalize_restored_database(database)
    assert "old_lease_rejected" in fixture.assert_restored_state(database, expected)["assertions"]
    assert Queue(database).recover_expired() == 1
    assert (
        fixture.assert_restored_state(database, expected, recovered=True)["counts"]
        == expected["counts"]
    )


def test_guest_evidence_helper_rejects_missing_alert_history(database):
    fixture = fixture_module()
    expected = fixture.seed_database(database)
    recovery.normalize_restored_database(database)
    with sqlite3.connect(database) as connection:
        connection.execute("DELETE FROM alert_events")
    with pytest.raises(recovery.RecoveryError, match="alert_events_not_preserved"):
        fixture.assert_restored_state(database, expected)


def test_guest_evidence_detects_wrong_restored_credentials(installation, contents):
    _, destination = installation
    for name, content in contents.items():
        (destination / name).write_bytes(content)
    fixture = fixture_module()
    expected = {"configuration": fixture.configuration_identity()}
    fixture.check_configuration_identity(expected)
    (destination / "basic-auth").write_bytes(b"wrong credentials")
    with pytest.raises(
        recovery.RecoveryError, match="restored_configuration_or_credentials_differ"
    ):
        fixture.check_configuration_identity(expected)


@pytest.mark.parametrize("name", ["management-wireguard", "management-ssh"])
def test_guest_evidence_cannot_accept_new_management_keys_or_policy(installation, contents, name):
    _, destination = installation
    contents.update(management_contents())
    for filename, content in contents.items():
        (destination / filename).write_bytes(content)
    fixture = fixture_module()
    expected = {"configuration": fixture.configuration_identity()}
    fixture.check_configuration_identity(expected)
    path = destination / name
    if name == "management-wireguard":
        path.write_bytes(
            path.read_bytes().replace(base64.b64encode(b"p" * 32), base64.b64encode(b"r" * 32))
        )
    else:
        path.write_bytes(management_contents("development")[name])
    with pytest.raises(
        recovery.RecoveryError, match="restored_configuration_or_credentials_differ"
    ):
        fixture.check_configuration_identity(expected)


def test_recovery_allows_real_mount_observation_to_become_visible_again(database):
    from sudo_mirror.database import connect
    from sudo_mirror.monitor import Monitor, storage_mount_state

    monitor = Monitor(database)
    monitor.storage_mount("mirror-storage", True, observed_at=10)
    recovery.normalize_restored_database(database)
    with connect(database) as connection:
        assert storage_mount_state(connection, "mirror-storage", now=11) == "unknown"
    monitor.storage_mount("mirror-storage", True, observed_at=12)
    with connect(database) as connection:
        assert storage_mount_state(connection, "mirror-storage", now=13) == "available"


def test_wrong_ciphertext_digest_fails_before_identity_or_service_operations(tmp_path, monkeypatch):
    from types import SimpleNamespace

    ciphertext = tmp_path / "fixture.age"
    ciphertext.write_bytes(b"encrypted fixture placeholder")
    monkeypatch.setattr(recovery, "verify_host", lambda *args: None)
    monkeypatch.setattr(
        recovery, "validate_identity", lambda _: pytest.fail("identity must not be read yet")
    )
    monkeypatch.setattr(
        recovery, "unit_states", lambda *args: pytest.fail("services must not be stopped")
    )
    arguments = SimpleNamespace(
        profile="ci-reduced",
        expected_commit=COMMIT,
        confirm_empty_state=True,
        expected_sha256="b" * 64,
        bundle=ciphertext,
        identity=tmp_path / "private",
    )
    with pytest.raises(recovery.RecoveryError, match="ciphertext_digest_mismatch"):
        recovery.restore_bundle(arguments)


def test_private_identity_rejects_plugins_or_multiple_keys(tmp_path, monkeypatch):
    path = tmp_path / "key"
    monkeypatch.setattr(recovery, "read_regular", lambda *args, **kwargs: path.read_bytes())
    for content in (
        b"AGE-PLUGIN-YUBIKEY-fixture",
        b"AGE-SECRET-KEY-1" + b"A" * 58 + b"\nAGE-SECRET-KEY-1" + b"B" * 58,
    ):
        path.write_bytes(content)
        with pytest.raises(recovery.RecoveryError, match="native_private_age_identity_required"):
            recovery.validate_identity(path)
    path.write_bytes(b"# native fixture key\nAGE-SECRET-KEY-1" + b"A" * 58 + b"\n")
    recovery.validate_identity(path)
