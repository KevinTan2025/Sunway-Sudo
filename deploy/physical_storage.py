"""Adopt the existing mirror data mount without formatting or replacing its mount unit."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile

import runtime_profile

ROOT = Path("/")
DATA_UUID = "6ed79e36-f568-4a0d-afe7-dbab869b144f"
REQUIRED = ("nodev", "nosuid", "noexec")


class StorageError(RuntimeError):
    pass


def terminate(signum, frame):
    raise SystemExit(128 + signum)


def install_interrupt_handlers() -> None:
    for name in ("SIGTERM", "SIGHUP"):
        signum = getattr(signal, name, None)
        if signum is not None:
            signal.signal(signum, terminate)


@contextmanager
def storage_lock():
    import fcntl

    path = ROOT / "run/lock/sudo-data-storage.lock"
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != 0
            or metadata.st_gid != 0
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise StorageError("unsafe_storage_lock")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


def command(arguments: list[str]) -> str:
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=30, check=False)
    if result.returncode:
        raise StorageError("storage_command_failed")
    return result.stdout.strip()


def read_fstab() -> tuple[bytes, os.stat_result]:
    path = ROOT / "etc/fstab"
    metadata = path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_uid != 0
        or metadata.st_gid != 0
        or metadata.st_mode & 0o022
        or metadata.st_size > 65536
    ):
        raise StorageError("unsafe_fstab")
    for directory in (ROOT / "etc", ROOT / "root"):
        item = directory.lstat()
        if not stat.S_ISDIR(item.st_mode) or item.st_uid != 0 or item.st_mode & 0o022:
            raise StorageError("unsafe_storage_parent")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise StorageError("fstab_changed")
        content = stream.read(65537)
    if len(content) > 65536:
        raise StorageError("unsafe_fstab")
    return content, metadata


def updated_fstab(content: bytes) -> bytes:
    lines = content.decode("utf-8").splitlines(keepends=True)
    found = []
    for index, line in enumerate(lines):
        fields = line.split("#", 1)[0].split()
        if len(fields) >= 2 and fields[1] == "/srv/mirror":
            found.append((index, fields))
    if len(found) != 1:
        raise StorageError("single_data_fstab_entry_required")
    index, fields = found[0]
    if (
        len(fields) != 6
        or fields[:3] != ["UUID=" + DATA_UUID, "/srv/mirror", "ext4"]
        or fields[4:] != ["0", "2"]
    ):
        raise StorageError("data_fstab_identity_invalid")
    options = fields[3].split(",")
    if (
        len(set(options)) != len(options)
        or not {"defaults", "noatime"}.issubset(options)
        or set(options) - {"defaults", "noatime", *REQUIRED}
    ):
        raise StorageError("data_fstab_options_invalid")
    if set(REQUIRED).issubset(options):
        return content
    fields[3] = ",".join([*options, *(option for option in REQUIRED if option not in options)])
    original = lines[index]
    comment = " #" + original.split("#", 1)[1].rstrip("\r\n") if "#" in original else ""
    ending = "\r\n" if original.endswith("\r\n") else "\n" if original.endswith("\n") else ""
    lines[index] = " ".join(fields) + comment + ending
    return "".join(lines).encode("utf-8")


def current_options() -> list[str]:
    raw = command(["findmnt", "-n", "-o", "OPTIONS", "--mountpoint", "/srv/mirror"])
    if not raw or len(raw) > 1024 or not re.fullmatch(r"[A-Za-z0-9_=,.+-]+", raw):
        raise StorageError("invalid_data_mount_options")
    options = raw.split(",")
    if "rw" not in options or "ro" in options or len(set(options)) != len(options):
        raise StorageError("writable_data_mount_required")
    return options


def sync_parent(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_fstab(content: bytes, metadata: os.stat_result) -> None:
    path = ROOT / "etc/fstab"
    descriptor, temporary = tempfile.mkstemp(prefix=".sudo-data-fstab-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchown(stream.fileno(), metadata.st_uid, metadata.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(metadata.st_mode))
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_parent(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def private_backup(content: bytes) -> None:
    parent = ROOT / "root/sudo-storage-backups"
    if parent.exists() or parent.is_symlink():
        metadata = parent.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_gid != 0
            or stat.S_IMODE(metadata.st_mode) != 0o700
        ):
            raise StorageError("unsafe_storage_backup_directory")
    else:
        parent.mkdir(mode=0o700)
    directory = Path(tempfile.mkdtemp(prefix="fstab-before-mirror-", dir=parent))
    path = directory / "fstab"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    sync_parent(directory)
    sync_parent(parent)


def verify_mount() -> None:
    # Recheck the physical partition/UUID/VM boundary, never just an available path.
    runtime_profile.validate_profile("mirror-development", None)
    if not set(REQUIRED).issubset(current_options()):
        raise StorageError("data_mount_hardening_required")


def transaction_options() -> dict:
    override = ROOT / "etc/systemd/system/srv-mirror.mount"
    if override.exists() or override.is_symlink():
        raise StorageError("existing_data_mount_unit_must_be_preserved")
    original, metadata = read_fstab()
    updated = updated_fstab(original)
    options = current_options()
    if updated == original and set(REQUIRED).issubset(options):
        return {"result": "unchanged", "data_uuid": DATA_UUID, "fstab_changed": False}
    private_backup(original)
    # Refuse concurrent fstab replacement/content changes before our first write.
    content_now, metadata_now = read_fstab()
    if content_now != original or (metadata_now.st_dev, metadata_now.st_ino) != (
        metadata.st_dev,
        metadata.st_ino,
    ):
        raise StorageError("fstab_changed")
    changed = False
    rollback_options = [
        *options,
        *(
            positive
            for negative, positive in zip(REQUIRED, ("dev", "suid", "exec"))
            if negative not in options
        ),
    ]
    try:
        changed = True
        atomic_fstab(updated, metadata)
        command(
            [
                "mount",
                "-o",
                "remount," + ",".join(dict.fromkeys([*options, *REQUIRED])),
                "/srv/mirror",
            ]
        )
        verify_mount()
        command(["systemctl", "daemon-reload"])
        return {
            "result": "configured",
            "data_uuid": DATA_UUID,
            "fstab_changed": updated != original,
            "fstab_sha256": hashlib.sha256(updated).hexdigest(),
        }
    except BaseException as error:
        if changed:
            try:
                atomic_fstab(original, metadata)
                command(["mount", "-o", "remount," + ",".join(rollback_options), "/srv/mirror"])
                runtime_profile.validate_profile("mirror-development", None)
                if set(current_options()) != set(options):
                    raise StorageError("data_mount_rollback_options_changed")
                command(["systemctl", "daemon-reload"])
            except BaseException:
                raise StorageError("data_mount_rollback_failed_operator_review_required") from error
        raise StorageError("data_mount_configuration_failed_rolled_back") from error


def apply_options(commit: str | None = None) -> dict:
    runtime_profile.validate_profile("mirror-development", commit)
    with storage_lock():
        return transaction_options()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply-options", action="store_true")
    parser.add_argument("--commit")
    args = parser.parse_args()
    if os.name == "posix":
        install_interrupt_handlers()
    try:
        if args.apply_options:
            result = apply_options(args.commit)
        else:
            runtime_profile.validate_profile("mirror-development", args.commit)
            verify_mount()
            result = {"result": "verified", "data_uuid": DATA_UUID}
        print(json.dumps(result))
        return 0
    except (
        OSError,
        ValueError,
        StorageError,
        runtime_profile.ProfileError,
        subprocess.SubprocessError,
    ) as error:
        reason = (
            str(error)
            if isinstance(error, (StorageError, runtime_profile.ProfileError))
            else "data_storage_unavailable"
        )
        print(json.dumps({"result": "refused", "reason": reason}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
