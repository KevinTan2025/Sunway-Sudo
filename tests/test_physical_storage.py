"""Existing mirror mount adoption, guarded mutation and exception rollback boundaries."""

from contextlib import nullcontext
import importlib.util
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
sys.path.insert(0, str(DEPLOY))
try:
    spec = importlib.util.spec_from_file_location(
        "physical_storage", DEPLOY / "physical_storage.py"
    )
    storage = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(storage)
finally:
    sys.path.pop(0)

ENTRY = f"UUID={storage.DATA_UUID} /srv/mirror ext4 defaults,noatime 0 2\n".encode()
ORIGINAL = (
    b"# existing root and boot entries remain unchanged\nUUID=root / ext4 defaults 0 1\n"
    + ENTRY
    + b"UUID=efi /boot/efi vfat umask=0077 0 1\n"
)


def test_update_only_exact_data_options_and_preserve_every_other_line():
    result = storage.updated_fstab(ORIGINAL)
    assert result.replace(b"defaults,noatime,nodev,nosuid,noexec", b"defaults,noatime") == ORIGINAL
    assert storage.updated_fstab(result) == result
    commented = ORIGINAL.replace(ENTRY, ENTRY.rstrip(b"\n") + b" # retain this comment\n")
    assert b" # retain this comment\n" in storage.updated_fstab(commented)


@pytest.mark.parametrize(
    "damage",
    ["wrong_uuid", "wrong_fs", "missing", "duplicate", "pass", "exec", "bind", "duplicate_option"],
)
def test_unknown_or_ambiguous_fstab_mount_is_never_adopted(damage):
    value = ORIGINAL
    if damage == "wrong_uuid":
        value = value.replace(storage.DATA_UUID.encode(), b"wrong")
    elif damage == "wrong_fs":
        value = value.replace(b"/srv/mirror ext4", b"/srv/mirror xfs")
    elif damage == "missing":
        value = value.replace(ENTRY, b"")
    elif damage == "duplicate":
        value += ENTRY
    elif damage == "pass":
        value = value.replace(b"noatime 0 2", b"noatime 0 0")
    else:
        option = {"exec": b"exec", "bind": b"bind", "duplicate_option": b"noatime"}[damage]
        value = value.replace(b"defaults,noatime", b"defaults,noatime," + option)
    with pytest.raises(storage.StorageError):
        storage.updated_fstab(value)


@pytest.fixture
def transaction(tmp_path, monkeypatch):
    state = {
        "content": ORIGINAL,
        "options": ["rw", "noatime"],
        "writes": [],
        "commands": [],
        "backups": [],
        "profile_calls": [],
        "fault": None,
        "fired": False,
    }
    metadata = SimpleNamespace(st_mode=stat.S_IFREG | 0o640, st_uid=0, st_gid=0, st_dev=5, st_ino=6)
    monkeypatch.setattr(storage, "ROOT", tmp_path)
    monkeypatch.setattr(storage, "storage_lock", nullcontext)
    monkeypatch.setattr(storage, "read_fstab", lambda: (state["content"], metadata))
    monkeypatch.setattr(storage, "private_backup", state["backups"].append)
    monkeypatch.setattr(storage, "current_options", lambda: list(state["options"]))

    def fault(stage):
        if state["fault"] == stage and not state["fired"]:
            state["fired"] = True
            raise RuntimeError("synthetic-private-error")
        if state["fault"] == "interrupt_" + stage and not state["fired"]:
            state["fired"] = True
            raise KeyboardInterrupt()
        if state["fault"] == "hup_" + stage and not state["fired"]:
            state["fired"] = True
            storage.terminate(1, None)

    def atomic(content, identity):
        assert (
            identity.st_uid == 0
            and identity.st_gid == 0
            and stat.S_IMODE(identity.st_mode) == 0o640
        )
        state["content"] = content
        state["writes"].append(content)
        fault("atomic")

    def profile(name, commit):
        assert name == "mirror-development"
        state["profile_calls"].append(commit)
        if len(state["profile_calls"]) >= 2:
            fault("identity")
        return {"profile": name}

    def command(arguments):
        state["commands"].append(arguments)
        if arguments[0] == "mount":
            assert arguments[:2] == ["mount", "-o"] and arguments[-1] == "/srv/mirror"
            options = arguments[2].removeprefix("remount,").split(",")
            state["options"] = [item for item in options if item not in {"dev", "suid", "exec"}]
            for negative, positive in zip(storage.REQUIRED, ("dev", "suid", "exec")):
                if positive in options and negative in state["options"]:
                    state["options"].remove(negative)
            fault("remount")
        else:
            assert arguments == ["systemctl", "daemon-reload"]
            fault("reload")
        return ""

    monkeypatch.setattr(storage, "atomic_fstab", atomic)
    monkeypatch.setattr(storage.runtime_profile, "validate_profile", profile)
    monkeypatch.setattr(storage, "command", command)
    return state


def test_guarded_transaction_backs_up_original_bytes_then_hardens_and_replays(transaction):
    state = transaction
    assert storage.apply_options("a" * 40)["result"] == "configured"
    assert state["profile_calls"][0] == "a" * 40
    assert state["backups"] == [ORIGINAL]
    assert set(state["options"]) == {"rw", "noatime", *storage.REQUIRED}
    counts = (len(state["writes"]), len(state["backups"]), len(state["commands"]))
    assert storage.apply_options()["result"] == "unchanged"
    assert counts == (len(state["writes"]), len(state["backups"]), len(state["commands"]))


@pytest.mark.parametrize(
    "stage",
    [
        "atomic",
        "remount",
        "identity",
        "reload",
        "interrupt_atomic",
        "interrupt_remount",
        "interrupt_identity",
        "interrupt_reload",
        "hup_remount",
    ],
)
def test_exception_or_interruption_restores_original_bytes_mode_and_exact_live_options(
    transaction, stage
):
    state = transaction
    state["fault"] = stage
    with pytest.raises(
        storage.StorageError, match="data_mount_configuration_failed_rolled_back"
    ) as caught:
        storage.apply_options()
    assert state["content"] == ORIGINAL and state["options"] == ["rw", "noatime"]
    assert state["backups"] == [ORIGINAL] and state["writes"][-1] == ORIGINAL
    assert "private" not in str(caught.value)


@pytest.mark.parametrize(
    "reason",
    [
        "mirror_vm_identity_invalid",
        "mirror_data_uuid_invalid",
        "mirror_mount_required",
        "mirror_root_device_invalid",
        "mirror_storage_symlink_invalid",
    ],
)
def test_host_mount_uuid_root_fallback_and_symlink_guard_reject_before_any_mutation(
    transaction, monkeypatch, reason
):
    def denied(*args):
        raise storage.runtime_profile.ProfileError(reason)

    monkeypatch.setattr(storage.runtime_profile, "validate_profile", denied)
    with pytest.raises(storage.runtime_profile.ProfileError):
        storage.apply_options()
    assert transaction["writes"] == transaction["backups"] == transaction["commands"] == []


def test_existing_mount_override_and_concurrent_fstab_change_are_refused_before_write(
    transaction, monkeypatch, tmp_path
):
    override = tmp_path / "etc/systemd/system/srv-mirror.mount"
    override.parent.mkdir(parents=True)
    override.write_text("must remain untouched")
    with pytest.raises(storage.StorageError, match="existing_data_mount_unit_must_be_preserved"):
        storage.apply_options()
    assert transaction["writes"] == transaction["backups"] == []
    override.unlink()
    metadata = SimpleNamespace(st_dev=5, st_ino=6)
    values = iter([(ORIGINAL, metadata), (ORIGINAL + b"# concurrent\n", metadata)])
    monkeypatch.setattr(storage, "read_fstab", lambda: next(values))
    with pytest.raises(storage.StorageError, match="fstab_changed"):
        storage.apply_options()
    assert transaction["writes"] == []


def test_failed_rollback_is_not_reported_as_restored(transaction, monkeypatch):
    def unavailable(*args):
        raise OSError("synthetic-private-failure")

    monkeypatch.setattr(storage, "atomic_fstab", unavailable)
    with pytest.raises(
        storage.StorageError, match="data_mount_rollback_failed_operator_review_required"
    ):
        storage.apply_options()


def test_term_and_hup_share_a_handler_and_captured_hup_rolls_back(transaction, monkeypatch):
    captured = {}
    monkeypatch.setattr(
        storage,
        "signal",
        SimpleNamespace(
            SIGTERM=15,
            SIGHUP=1,
            signal=lambda number, handler: captured.setdefault(number, handler),
        ),
    )
    storage.install_interrupt_handlers()
    assert captured[1] is captured[15] is storage.terminate
    original = storage.command
    fired = False

    def command(arguments):
        nonlocal fired
        result = original(arguments)
        if arguments[0] == "mount" and not fired:
            fired = True
            captured[1](1, None)
        return result

    monkeypatch.setattr(storage, "command", command)
    with pytest.raises(storage.StorageError, match="rolled_back"):
        storage.apply_options()
    assert transaction["content"] == ORIGINAL and transaction["options"] == ["rw", "noatime"]


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() != 0, reason="actual root POSIX metadata fixture"
)
def test_actual_atomic_fstab_and_private_backup_preserve_mode_and_remove_temporary_files(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(storage, "ROOT", tmp_path)
    (tmp_path / "etc").mkdir(mode=0o755)
    (tmp_path / "root").mkdir(mode=0o700)
    path = tmp_path / "etc/fstab"
    path.write_bytes(ORIGINAL)
    path.chmod(0o640)
    original, metadata = storage.read_fstab()
    storage.private_backup(original)
    storage.atomic_fstab(storage.updated_fstab(original), metadata)
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    storage.atomic_fstab(original, metadata)
    assert path.read_bytes() == ORIGINAL
    backups = list((tmp_path / "root/sudo-storage-backups").glob("*/fstab"))
    assert len(backups) == 1 and backups[0].read_bytes() == ORIGINAL
    assert stat.S_IMODE(backups[0].stat().st_mode) == 0o600
    assert not list((tmp_path / "etc").glob(".sudo-data-fstab-*"))


def test_storage_source_selects_physical_adoption_without_iso_image_or_mount_replacement():
    source = (DEPLOY / "configure-mirror-runtime.sh").read_text()
    physical = source.split("if ((physical)); then\n")[-1].split("else\nimage_dir=", 1)[0]
    assert "physical_storage.py" in physical and "--apply-options" in physical
    assert not any(
        command in physical
        for command in (
            "mkfs",
            "fallocate",
            "iso.ext4",
            'install -m 0644 "$source_dir/iso-storage.mount"',
        )
    )
    assert "profile=mirror-development" in source and "if [[ $profile != ci-reduced ]]" in source
    for name in ("apt", "observability"):
        template = (
            DEPLOY
            / ("apt-cache-mirror.mount" if name == "apt" else "observability-storage-mirror.mount")
        ).read_text()
        for value in (
            "After=srv-mirror.mount",
            "Requires=srv-mirror.mount",
            "BindsTo=srv-mirror.mount",
            "ConditionPathIsMountPoint=/srv/mirror",
            "What=/srv/mirror/.sudo-storage/",
        ):
            assert value in template
    bootstrap = (DEPLOY / "bootstrap-development.sh").read_text()
    assert bootstrap.index(
        'runtime_profile.py" --profile "$profile" --pre-install'
    ) < bootstrap.index("install -d")


def test_package_budget_uses_root_and_separates_physical_image_allocation():
    source = (DEPLOY / "observability-bootstrap.sh").read_text()
    assert "free = shutil.disk_usage('/').free" in source
    assert "image.exists() or sys.argv[3] == 'mirror-development'" in source
    for name in ("apt-bootstrap.sh", "observability-bootstrap.sh"):
        source = (DEPLOY / name).read_text()
        assert "image_dir == /srv/mirror/.sudo-storage" in source
        assert "root_free >= 2147483648" in source
        assert 'free_bytes=$(df --output=avail -B1 "$image_dir"' in source


@pytest.mark.parametrize(
    "logical,label,owner,success",
    [
        (1073741824, "sudoapt", 0, True),
        (1073741823, "sudoapt", 0, False),
        (1073741824, "foreign", 0, False),
        (1073741824, "sudoapt", 1000, False),
    ],
)
def test_actual_apt_replay_branch_preserves_existing_bytes_and_refuses_wrong_identity(
    tmp_path, logical, label, owner, success
):
    """Execute the real guarded branch with modeled public stat/blkid/df/fallocate.

    No real mount/format/allocation occurs; this proves branch selection and byte
    preservation, not an actual filesystem UUID or loop-device runtime result.
    """
    bash = shutil.which("bash") or (
        "C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else None
    )
    if not bash:
        pytest.skip("Bash unavailable")
    source = (DEPLOY / "apt-bootstrap.sh").read_text()
    start = source.index(
        "if [[ -e $image || -L $image ]]; then",
        source.index("stop_optional_unit sudo-apt-maintenance.timer"),
    )
    end = source.index('if ! mountpoint -q "$mount_dir";', start)
    fragment = source[start:end]
    image, trace = tmp_path / "existing-image", tmp_path / "allocations"
    content = b"existing-image-contents-and-uuid-model-must-be-preserved"
    image.write_bytes(content)
    script = f"""set -Eeuo pipefail
image={shlex.quote(image.as_posix())}
image_dir={shlex.quote(tmp_path.as_posix())}
trace={shlex.quote(trace.as_posix())}
die() {{ exit 21; }}
stat() {{ case "$2" in %u) echo {owner};; %s) echo {logical};; %b) echo 2097152;; *) exit 99;; esac; }}
blkid() {{ case "$3" in TYPE) echo ext4;; LABEL) echo {label};; *) exit 99;; esac; }}
df() {{ printf 'Avail\\n10737418240\\n'; }}
fallocate() {{ printf '%s\\n' "$*" >>"$trace"; }}
mkfs.ext4() {{ exit 99; }}
{fragment}
"""
    result = subprocess.run(
        [bash, "--noprofile", "--norc", "-s"],
        input=script,
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert (result.returncode == 0) is success
    assert image.read_bytes() == content
    if success:
        assert trace.read_text().startswith("-l 1073741824 ")
    else:
        assert not trace.exists()
