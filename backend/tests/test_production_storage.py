"""Production migration guards, durable commit and rollback fault injection."""

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from contextlib import contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
sys.path.insert(0, str(DEPLOY))
try:
    spec = importlib.util.spec_from_file_location(
        "production_storage", DEPLOY / "production_storage.py"
    )
    storage = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(storage)
finally:
    sys.path.pop(0)


def test_capacity_accounts_for_both_images_iso_budgets_and_reserve(monkeypatch):
    required = 410 * storage.GIB
    monkeypatch.setattr(storage.shutil, "disk_usage", lambda path: SimpleNamespace(free=required))
    assert storage.capacity(allocate=True)["required_data_free_bytes"] == required
    monkeypatch.setattr(
        storage.shutil, "disk_usage", lambda path: SimpleNamespace(free=required - 1)
    )
    with pytest.raises(storage.StorageError, match="data_budget_insufficient"):
        storage.capacity(allocate=True)


def test_production_has_independent_root_reserve(monkeypatch):
    monkeypatch.setattr(
        storage.shutil,
        "disk_usage",
        lambda path: SimpleNamespace(
            free=storage.GIB if path == storage.ROOT else 450 * storage.GIB
        ),
    )
    with pytest.raises(storage.StorageError, match="root_reserve"):
        storage.capacity(allocate=True)


@pytest.mark.parametrize("change", ["uuid", "source", "fstype", "options", "backing", "missing"])
def test_wrong_mount_cannot_be_copied_or_adopted(monkeypatch, change):
    record = {
        "image": "/srv/mirror/.sudo-storage/test.ext4",
        "bytes": 200 * storage.GIB,
        "uuid": "expected",
    }
    item = {
        "source": "/dev/loop2",
        "fstype": "ext4",
        "uuid": "expected",
        "options": "rw,nodev,nosuid,noexec",
    }
    if change in item:
        item[change] = "wrong"
    monkeypatch.setattr(storage, "image_identity", lambda *args: {})
    monkeypatch.setattr(storage, "mounted", lambda path: None if change == "missing" else item)
    monkeypatch.setattr(
        storage, "command", lambda args: "/wrong.ext4" if change == "backing" else record["image"]
    )
    with pytest.raises(storage.StorageError, match="mount_identity|backing_mismatch"):
        storage.verify_volume(record, "/var/cache/sudoapt")


def test_active_writer_refuses_before_any_storage_change(monkeypatch):
    monkeypatch.setattr(storage, "command", lambda args: "active")
    with pytest.raises(storage.StorageError, match="writer_not_stopped:sudo-api.service"):
        storage.require_quiescent()


def test_existing_file_never_reaches_mkfs(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "ROOT", tmp_path)
    monkeypatch.setattr(storage, "directory", lambda *args, **kwargs: None)
    monkeypatch.setattr(storage.os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), raising=False)
    path = storage.local(storage.new_image_path("apt", "a" * 32))
    path.parent.mkdir(parents=True)
    path.write_bytes(b"preserve existing data")
    commands = []
    monkeypatch.setattr(storage, "command", lambda *args, **kwargs: commands.append(args))
    with pytest.raises(FileExistsError):
        storage.create_image("apt", {"transaction": "a" * 32})
    assert path.read_bytes() == b"preserve existing data"
    assert commands == []


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """Model units/mounts and real journal files, injecting failures at boundaries."""
    monkeypatch.setattr(storage, "ROOT", tmp_path)
    monkeypatch.setattr(storage, "migration_lock", nullcontext)
    monkeypatch.setattr(storage.physical_storage, "sync_parent", lambda path: None)
    state = {
        "commands": [],
        "fault": None,
        "fired": False,
        "new_images": [],
        "target_calls": 0,
        "mounts": {},
        "copies": [],
        "quiescent": True,
    }

    def guard():
        state["target_calls"] += 1
        if state["fault"] == "host":
            raise storage.StorageError("wrong_production_vm")
        return {"data_uuid": storage.runtime_profile.MIRROR_DATA_UUID}

    def directory(path, *, create=False, private=False):
        if create:
            path.mkdir(parents=True, exist_ok=True)

    def atomic(path, content, mode=0o600):
        path.parent.mkdir(parents=True, exist_ok=True)
        if (
            state["fault"] == "config"
            and path.name == "var-lib-sudometrics.mount"
            and not state["fired"]
        ):
            state["fired"] = True
            raise OSError("injected config replacement failure")
        path.write_bytes(content)
        if state["fault"] == "after_commit" and path.name == "current.json":
            raise OSError("injected directory fsync failure after rename")

    old = {}
    for name, volume in storage.VOLUMES.items():
        old[name] = {
            "image": volume["old_image"],
            "bytes": volume["old_bytes"],
            "uuid": volume["old_uuid"],
            "inode": [1, 2],
        }
        state["mounts"][volume["target"]] = dict(old[name])
        atomic(
            storage.local("/etc/systemd/system/" + volume["unit"]),
            storage.mount_unit(name, volume["old_image"]),
        )

    def command(args, **kwargs):
        state["commands"].append(args)
        if args[:2] == ["systemctl", "stop"]:
            volume = next(item for item in storage.VOLUMES.values() if item["unit"] == args[2])
            state["mounts"].pop(volume["target"], None)
        elif args[:2] == ["systemctl", "start"]:
            name = next(key for key, item in storage.VOLUMES.items() if item["unit"] == args[2])
            volume = storage.VOLUMES[name]
            content = storage.local("/etc/systemd/system/" + args[2]).read_text()
            image = next(line[5:] for line in content.splitlines() if line.startswith("What="))
            if "production-" in image:
                if state["fault"] in ("mount", "rollback") and not state["fired"]:
                    state["fired"] = True
                    raise storage.StorageError("injected_new_mount_failure")
                state["mounts"][volume["target"]] = next(
                    item for item in state["new_images"] if item["image"] == image
                )
            else:
                if state["fault"] == "rollback":
                    raise storage.StorageError("injected_old_mount_recovery_failure")
                state["mounts"][volume["target"]] = dict(old[name])
        elif args[:2] == ["systemctl", "show"]:
            if "--property=DropInPaths" in args:
                return str(storage.writer_gate_path(args[2]))
            if "--property=What" in args:
                return next(
                    line[5:]
                    for line in storage.local("/etc/systemd/system/" + args[2])
                    .read_text()
                    .splitlines()
                    if line.startswith("What=")
                )
            if "--property=ExecStart" in args:
                return "shrink 180G -f --storage.tsdb.retention.size=6GB --storage.tsdb.retention.time=30d"
            return "srv-mirror.mount"
        elif (
            args[:2] == ["systemctl", "daemon-reload"]
            and state["fault"] == "reload"
            and not state["fired"]
            and state["new_images"]
        ):
            state["fired"] = True
            raise storage.StorageError("injected_daemon_reload_failure")
        return ""

    def create(name, journal):
        item = {
            "image": storage.new_image_path(name, journal["transaction"]),
            "bytes": storage.BUDGET[name + "_bytes"],
            "uuid": name + "-new-uuid",
            "inode": [3, 4],
        }
        journal["new"][name] = item
        state["new_images"].append(dict(item))
        storage.save(journal)
        return item

    def copy(name, journal):
        if state["fault"] == "copy":
            raise storage.StorageError("injected_checksum_difference")
        if state["fault"] == "interrupt":
            raise KeyboardInterrupt
        if state["fault"] == "race":
            storage.local(storage.CONFIG_PATHS[0]).write_bytes(b"operator's concurrent edit")
        state["copies"].append(name)

    def verify_volume(record, mountpoint):
        actual = state["mounts"].get(mountpoint)
        if actual is None or actual["image"] != record["image"] or actual["uuid"] != record["uuid"]:
            raise storage.StorageError("modeled_wrong_volume")
        return dict(record)

    monkeypatch.setattr(storage, "target", guard)
    monkeypatch.setattr(storage, "directory", directory)
    monkeypatch.setattr(storage, "atomic", atomic)
    monkeypatch.setattr(storage, "read_file", lambda path: path.read_bytes())
    monkeypatch.setattr(storage, "capacity", lambda **kwargs: {"data_free_bytes": 80 * storage.GIB})
    monkeypatch.setattr(storage, "require_quiescent", lambda: None)
    monkeypatch.setattr(storage, "require_utilities", lambda: None)
    monkeypatch.setattr(storage, "legacy_volumes", lambda: old)
    monkeypatch.setattr(storage, "create_image", create)
    monkeypatch.setattr(storage, "migrate_files", copy)
    monkeypatch.setattr(storage, "verify_volume", verify_volume)
    monkeypatch.setattr(storage, "mounted", lambda path: state["mounts"].get(path))
    monkeypatch.setattr(storage, "command", command)
    state["old"] = old
    return state


def test_success_commits_mounts_preserves_old_images_and_is_idempotent(machine):
    result = storage.apply("a" * 40)
    assert result["result"] == "configured"
    assert set(machine["copies"]) == {"apt", "metrics"}
    assert result["budget"]["apt_bytes"] == 200 * storage.GIB
    assert len(result["old_images_retained"]) == 2
    assert not (storage.local(storage.STATE) / "pending.json").exists()
    assert storage.verify()["transaction"] == result["transaction"]
    assert storage.apply("b" * 40)["transaction"] == result["transaction"]
    assert len(machine["new_images"]) == 2


def test_prepare_is_read_only_and_exposes_exact_budget(machine):
    result = storage.prepare()
    assert result["result"] == "ready"
    assert result["budget"]["data_reserve_bytes"] == 50 * storage.GIB
    assert not storage.local(storage.STATE).exists()
    assert machine["new_images"] == []


def test_missing_copy_tool_fails_before_creating_image(monkeypatch):
    monkeypatch.setattr(
        storage.shutil, "which", lambda name: None if name == "rsync" else "/usr/bin/" + name
    )
    with pytest.raises(storage.StorageError, match="storage_utility_missing:rsync"):
        storage.require_utilities()


@pytest.mark.parametrize("fault", ["copy", "interrupt", "config", "reload", "mount"])
def test_failures_restore_both_old_mounts_and_configuration(machine, fault):
    originals = {path: storage.local(path).read_bytes() for path in storage.CONFIG_PATHS[:2]}
    machine["fault"] = fault
    with pytest.raises(storage.StorageError, match="failed_rolled_back"):
        storage.apply("a" * 40)
    for volume in storage.VOLUMES.values():
        assert machine["mounts"][volume["target"]]["image"] == volume["old_image"]
    for path, original in originals.items():
        assert storage.local(path).read_bytes() == original
    for path in storage.DROPINS:
        assert not storage.local(path).exists()
    assert not (storage.local(storage.STATE) / "current.json").exists()
    assert not (storage.local(storage.STATE) / "pending.json").exists()
    assert machine["new_images"]  # Reserved images remain for inspection; no silent deletion.


def test_wrong_vm_fails_before_state_or_image_creation(machine):
    machine["fault"] = "host"
    with pytest.raises(storage.StorageError, match="wrong_production_vm"):
        storage.apply("a" * 40)
    assert machine["new_images"] == []
    assert not storage.local(storage.STATE).exists()


def test_configuration_change_during_copy_is_preserved_and_never_activated(machine):
    machine["fault"] = "race"
    with pytest.raises(storage.StorageError, match="failed_rolled_back"):
        storage.apply("a" * 40)
    assert storage.local(storage.CONFIG_PATHS[0]).read_bytes() == b"operator's concurrent edit"
    assert not any(args[:2] == ["systemctl", "stop"] for args in machine["commands"])


def test_failed_rollback_retains_journal_and_explicit_recovery_uses_original_mounts(machine):
    machine["fault"] = "rollback"
    with pytest.raises(storage.StorageError, match="rollback_failed_operator_review"):
        storage.apply("a" * 40)
    pending = json.loads((storage.local(storage.STATE) / "pending.json").read_text())
    journal = json.loads(storage.journal_path(pending["transaction"]).read_text())
    assert journal["phase"] == "failed"
    assert journal["failure_reason"] == "injected_new_mount_failure"
    machine["fault"] = None
    result = storage.rollback(pending["transaction"])
    assert result["result"] == "rolled_back"
    assert not (storage.local(storage.STATE) / "pending.json").exists()
    assert len(result["retained_new_images"]) == 2
    for volume in storage.VOLUMES.values():
        assert machine["mounts"][volume["target"]]["image"] == volume["old_image"]


def test_commit_rename_followed_by_fsync_failure_never_rolls_back(machine):
    machine["fault"] = "after_commit"
    result = storage.apply("a" * 40)
    assert result["result"] == "configured"
    assert result["cleanup_warnings"] == ["commit_cleanup_pending"]
    assert storage.verify()["cleanup_warnings"] == ["committed_transaction_cleanup_pending"]
    with pytest.raises(storage.StorageError, match="committed_storage_cannot"):
        storage.rollback(result["transaction"])
    assert all("production-" in item["image"] for item in machine["mounts"].values())


def test_configuration_drift_blocks_verification(machine):
    storage.apply("a" * 40)
    storage.local(next(iter(storage.DROPINS))).write_text("[Service]\nExecStart=unsafe\n")
    with pytest.raises(storage.StorageError, match="configuration_drift"):
        storage.verify()


def test_pending_journal_prevents_reallocation(machine):
    storage.local(storage.STATE).mkdir(parents=True)
    storage.write_json(storage.local(storage.STATE) / "pending.json", {"transaction": "a" * 32})
    with pytest.raises(storage.StorageError, match="requires_recovery"):
        storage.apply("a" * 40)
    assert not machine["new_images"]


def test_journal_cannot_redirect_recovery_to_another_image(machine):
    result = storage.apply("a" * 40)
    journal = json.loads(storage.journal_path(result["transaction"]).read_text())
    journal["old"]["apt"]["image"] = "/dev/sda2"
    with pytest.raises(storage.StorageError, match="invalid_legacy"):
        storage.recover(journal)


def test_source_commit_does_not_require_installed_new_release(monkeypatch):
    calls = []
    monkeypatch.setattr(
        storage.runtime_profile,
        "validate_install_target",
        lambda profile: calls.append(profile) or {},
    )
    monkeypatch.setattr(
        storage.physical_storage, "current_options", lambda: ["rw", "nodev", "nosuid", "noexec"]
    )
    assert storage.target() == {}
    assert calls == ["production"]


def test_migration_locks_follow_installer_runtime_data_order(monkeypatch):
    events = []

    @contextmanager
    def lock(name):
        events.append(("acquire", name))
        try:
            yield
        finally:
            events.append(("release", name))

    monkeypatch.setattr(storage, "shared_lock", lambda path: lock(str(path)))
    monkeypatch.setattr(storage.physical_storage, "storage_lock", lambda: lock("data"))
    with storage.migration_lock():
        events.append(("work", "copy"))
    names = [
        str(storage.local("/var/lib/sudo-deploy/deploy.lock")),
        str(storage.local("/run/lock/sudo-mirror-runtime.lock")),
        "data",
    ]
    assert events == [
        *(("acquire", name) for name in names),
        ("work", "copy"),
        *(("release", name) for name in reversed(names)),
    ]


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock and metadata")
@pytest.mark.parametrize(
    "location", ["var/lib/sudo-deploy/deploy.lock", "run/lock/sudo-mirror-runtime.lock"]
)
def test_real_shared_lock_excludes_installer_and_runtime(tmp_path, monkeypatch, location):
    monkeypatch.setattr(storage, "ROOT", tmp_path)
    monkeypatch.setattr(storage, "ROOT_UID", os.getuid())
    monkeypatch.setattr(storage, "directory", lambda *args, **kwargs: None)
    path = tmp_path / location
    path.parent.mkdir(parents=True)
    if location.startswith("run/"):
        path.parent.chmod(0o1777)
    with storage.shared_lock(path):
        with pytest.raises(BlockingIOError):
            with storage.shared_lock(path):
                pytest.fail("A competing installer/runtime acquired the migration lock")
    with storage.shared_lock(path):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX nofollow and link metadata")
@pytest.mark.parametrize("hostile", ["symlink", "hardlink", "fifo", "mode", "parent"])
def test_shared_lock_rejects_hostile_lock_paths(tmp_path, monkeypatch, hostile):
    monkeypatch.setattr(storage, "ROOT", tmp_path)
    monkeypatch.setattr(storage, "ROOT_UID", os.getuid())
    monkeypatch.setattr(storage, "directory", lambda *args, **kwargs: None)
    path = storage.local("/run/lock/sudo-mirror-runtime.lock")
    path.parent.mkdir(parents=True)
    path.parent.chmod(0o1777 if hostile != "parent" else 0o777)
    original = tmp_path / "original"
    original.write_bytes(b"preserved")
    original.chmod(0o600)
    if hostile == "symlink":
        path.symlink_to(original)
    elif hostile == "hardlink":
        os.link(original, path)
    elif hostile == "fifo":
        os.mkfifo(path, 0o600)
    else:
        path.write_bytes(b"")
        path.chmod(0o640 if hostile == "mode" else 0o600)
    with pytest.raises((OSError, storage.StorageError)):
        with storage.shared_lock(path):
            pytest.fail("Unsafe migration lock accepted")
    assert original.read_bytes() == b"preserved"


def test_unknown_writer_gate_refuses_without_pending_or_image_creation(machine):
    gate = storage.writer_gate_path(storage.WRITERS[-1])
    gate.parent.mkdir(parents=True)
    gate.write_bytes(b"operator configuration")
    with pytest.raises(storage.StorageError, match="unmanaged_production_writer_gate"):
        storage.apply("a" * 40)
    assert gate.read_bytes() == b"operator configuration"
    assert not storage.writer_gate_path(storage.WRITERS[0]).exists()
    assert not (storage.local(storage.STATE) / "pending.json").exists()
    assert machine["new_images"] == []


def test_pending_marker_is_created_only_after_all_persistent_gates_are_loaded(machine, monkeypatch):
    write_json = storage.write_json
    seen = []

    def guarded_write(path, value):
        if path.name == "pending.json":
            storage.verify_writer_gates()
            assert ["systemctl", "daemon-reload"] in machine["commands"]
            seen.append("gates loaded before pending")
        write_json(path, value)

    monkeypatch.setattr(storage, "write_json", guarded_write)
    storage.apply("a" * 40)
    assert seen == ["gates loaded before pending"]
    assert not (storage.local(storage.STATE) / "pending.json").exists()
    assert all(
        storage.writer_gate_path(unit).read_bytes() == storage.WRITER_GATE
        for unit in storage.WRITERS
    )


def test_gate_drift_after_commit_is_detected(machine):
    storage.apply("a" * 40)
    storage.writer_gate_path("sudo-api.service").write_bytes(b"[Unit]\nConditionPathExists=\n")
    with pytest.raises(storage.StorageError, match="writer_gate_drift"):
        storage.verify()


def test_gate_installation_cannot_disguise_a_writer_start(machine, monkeypatch):
    checks = []

    def quiescent():
        checks.append(None)
        if len(checks) == 2:
            raise storage.StorageError("storage_writer_not_stopped:sudo-api.service")

    monkeypatch.setattr(storage, "require_quiescent", quiescent)
    with pytest.raises(storage.StorageError, match="writer_not_stopped"):
        storage.apply("a" * 40)
    assert not (storage.local(storage.STATE) / "pending.json").exists()
    assert machine["new_images"] == []


@pytest.mark.skipif(os.name != "posix", reason="Linux systemd condition evaluation")
def test_retained_gate_blocks_reboot_writers_until_recovery_settles(machine):
    binary = shutil.which("systemd-analyze")
    if binary is None:
        pytest.skip("systemd-analyze unavailable")
    machine["fault"] = "rollback"
    with pytest.raises(storage.StorageError, match="rollback_failed_operator_review"):
        storage.apply("a" * 40)
    pending = storage.local(storage.STATE) / "pending.json"
    transaction = json.loads(pending.read_text())["transaction"]
    content = storage.writer_gate_path("sudo-api.service").read_text()
    condition = next(
        line for line in content.splitlines() if line.startswith("ConditionPathExists=")
    )
    assert condition == "ConditionPathExists=!" + storage.STATE + "/pending.json"
    condition = condition.replace(storage.STATE, str(storage.local(storage.STATE)), 1)
    denied = subprocess.run([binary, "condition", condition], capture_output=True, text=True)
    assert denied.returncode != 0, denied.stdout + denied.stderr
    machine["fault"] = None
    storage.rollback(transaction)
    assert not pending.exists()
    assert storage.writer_gate_path("sudo-api.service").read_text() == content
    allowed = subprocess.run([binary, "condition", condition], capture_output=True, text=True)
    assert allowed.returncode == 0, allowed.stdout + allowed.stderr


def test_production_iso_limits_are_real_upstream_and_single_release():
    from sudo_mirror.iso.config import IsoSettings

    settings = IsoSettings.load(DEPLOY / "iso-production.toml")
    assert settings.enabled_transfers == ("debian-13-dvd-1-amd64",)
    assert settings.public_base_url == "https://sudo.kevin.moe"
    assert settings.fixture is False
    assert settings.min_free_bytes == storage.BUDGET["data_reserve_bytes"]
    assert settings.max_published_bytes == storage.BUDGET["published_bytes"]
    assert settings.max_staging_bytes == storage.BUDGET["staging_bytes"]
    assert settings.max_iso_bytes == storage.BUDGET["max_iso_bytes"]
