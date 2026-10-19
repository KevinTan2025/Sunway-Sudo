"""Migrate the identified production VM to bounded storage without repartitioning.

Only exclusively created regular image files can be formatted. Old images remain
intact, and a durable journal permits recovery after an interrupted mount switch.
Application services must be stopped by the operator before apply or rollback.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

import physical_storage
import runtime_profile

ROOT = Path("/")
ROOT_UID = 0
GIB = 1024**3
STATE = "/var/lib/sudo-production-storage"
IMAGE_DIRECTORY = "/srv/mirror/.sudo-storage"
BUDGET = {
    "apt_bytes": 200 * GIB,
    "metrics_bytes": 8 * GIB,
    "published_bytes": 120 * GIB,
    "staging_bytes": 32 * GIB,
    "max_iso_bytes": 10 * GIB,
    "data_reserve_bytes": 50 * GIB,
    "root_reserve_bytes": 5 * GIB,
    "apt_cleanup_target_bytes": 180 * GIB,
    "metrics_retention_bytes": 6 * GIB,
}
VOLUMES = {
    "apt": {
        "target": "/var/cache/sudoapt",
        "unit": "var-cache-sudoapt.mount",
        "old_image": IMAGE_DIRECTORY + "/apt-cache.ext4",
        "old_bytes": GIB,
        "old_uuid": "fcb1a068-bd85-4e6c-98c1-a1d65e1cc705",
        "before": "apt-cacher-ng.service",
    },
    "metrics": {
        "target": "/var/lib/sudometrics",
        "unit": "var-lib-sudometrics.mount",
        "old_image": IMAGE_DIRECTORY + "/metrics.ext4",
        "old_bytes": GIB // 2,
        "old_uuid": "3fd37abd-262d-41ee-8f12-a5967e1057d4",
        "before": "prometheus.service prometheus-node-exporter.service grafana-server.service",
    },
}
DROPINS = {
    "/etc/systemd/system/sudo-apt-maintenance.service.d/40-production-storage.conf": "production-apt-maintenance.conf",
    "/etc/systemd/system/prometheus.service.d/40-production-storage.conf": "production-prometheus-storage.conf",
}
CONFIG_PATHS = tuple(
    "/etc/systemd/system/" + volume["unit"] for volume in VOLUMES.values()
) + tuple(DROPINS)
WRITERS = (
    "sudo-api.service",
    "apt-cacher-ng.service",
    "sudo-apt-maintenance.timer",
    "sudo-apt-maintenance.service",
    "prometheus.service",
    "grafana-server.service",
    "prometheus-node-exporter.service",
    *(
        f"sudo-{name}.{suffix}"
        for name in (
            "packages",
            "metrics",
            "monitor",
            "iso-discovery",
            "iso-worker",
            "iso-reconcile",
        )
        for suffix in ("timer", "service")
    ),
)
REQUIRED_OPTIONS = {"rw", "nodev", "nosuid", "noexec"}
WRITER_GATE_NAME = "90-production-storage-transaction.conf"
WRITER_GATE = (
    "# Managed by SUDO production storage. Retained after migration for interrupted recovery.\n"
    "[Unit]\nConditionPathExists=!" + STATE + "/pending.json\n"
).encode()


class StorageError(RuntimeError):
    pass


def local(name: str) -> Path:
    return ROOT / name.lstrip("/")


def command(arguments: list[str], *, timeout: int = 60, missing: bool = False) -> str:
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=timeout, check=False)
    if missing and result.returncode == 1:
        return ""
    if result.returncode:
        raise StorageError("storage_command_failed:" + arguments[0])
    return result.stdout.strip()


def directory(path: Path, *, create: bool = False, private: bool = False) -> None:
    # Check every ancestor, so an otherwise safe final directory cannot hide a symlink.
    if path != ROOT:
        directory(path.parent)
    if create and not path.exists() and not path.is_symlink():
        path.mkdir(mode=0o700 if private else 0o755)
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_mode & 0o022
        or private
        and stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise StorageError("unsafe_storage_directory")


@contextmanager
def shared_lock(path: Path):
    """Use the same lock inodes as the release installer and runtime provisioner."""
    import fcntl

    if path.parent == local("/run/lock"):
        directory(path.parent.parent)
        parent = path.parent.lstat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != ROOT_UID
            or parent.st_mode & 0o022
            and stat.S_IMODE(parent.st_mode) != 0o1777
        ):
            raise StorageError("unsafe_shared_lock_directory")
    else:
        directory(path.parent)
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != ROOT_UID
            or metadata.st_nlink != 1
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise StorageError("unsafe_shared_storage_lock")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


@contextmanager
def migration_lock():
    # Runtime provisioning takes runtime -> data; platform takes deploy -> runtime.
    # Preserve that order so no installer can resume writers during a long copy.
    with ExitStack() as locks:
        for path in ("/var/lib/sudo-deploy/deploy.lock", "/run/lock/sudo-mirror-runtime.lock"):
            locks.enter_context(shared_lock(local(path)))
        locks.enter_context(physical_storage.storage_lock())
        yield


def writer_gate_path(unit: str) -> Path:
    return local(f"/etc/systemd/system/{unit}.d/{WRITER_GATE_NAME}")


def verify_writer_gates() -> None:
    for unit in WRITERS:
        path = writer_gate_path(unit)
        if read_file(path) != WRITER_GATE:
            raise StorageError("production_writer_gate_drift")
        loaded = command(["systemctl", "show", unit, "--property=DropInPaths", "--value"])
        if str(path) not in loaded.split():
            raise StorageError("production_writer_gate_not_loaded")


def install_writer_gates() -> None:
    # These no-op guards remain installed after commit/rollback. The durable
    # pending marker blocks boot-time starts until the transaction is settled.
    # Refuse every unknown file before writing any guard.
    for unit in WRITERS:
        path = writer_gate_path(unit)
        directory(path.parent, create=True)
        if (path.exists() or path.is_symlink()) and read_file(path) != WRITER_GATE:
            raise StorageError("unmanaged_production_writer_gate")
    for unit in WRITERS:
        atomic(writer_gate_path(unit), WRITER_GATE, 0o644)
    command(["systemctl", "daemon-reload"])
    verify_writer_gates()
    require_quiescent()


def read_file(path: Path, limit: int = 262144) -> bytes:
    return runtime_profile.root_file(path, limit=limit)


def atomic(path: Path, content: bytes, mode: int = 0o600) -> None:
    directory(path.parent)
    if path.exists() or path.is_symlink():
        read_file(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".production-storage-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        physical_storage.sync_parent(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write_json(path: Path, value: dict) -> None:
    atomic(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())


def target() -> dict:
    identity = runtime_profile.validate_install_target("production")
    if not REQUIRED_OPTIONS.issubset(set(physical_storage.current_options())):
        raise StorageError("physical_data_mount_hardening_required")
    return identity


def require_quiescent() -> None:
    for unit in WRITERS:
        state = command(["systemctl", "show", "--property=ActiveState", "--value", unit])
        if state not in ("inactive", "failed"):
            raise StorageError("storage_writer_not_stopped:" + unit)


def require_utilities() -> None:
    for executable in (
        "rsync",
        "mkfs.ext4",
        "fallocate",
        "blkid",
        "findmnt",
        "losetup",
        "mount",
        "umount",
        "sync",
        "systemctl",
    ):
        if shutil.which(executable) is None:
            raise StorageError("storage_utility_missing:" + executable)


def capacity(*, allocate: bool, reuse_images: bool = False) -> dict:
    data_free = shutil.disk_usage(local("/srv/mirror")).free
    root_free = shutil.disk_usage(ROOT).free
    required = BUDGET["data_reserve_bytes"]
    if allocate:
        required += BUDGET["published_bytes"] + BUDGET["staging_bytes"]
        if not reuse_images:
            required += BUDGET["apt_bytes"] + BUDGET["metrics_bytes"]
    if data_free < required:
        raise StorageError("production_data_budget_insufficient")
    if root_free < BUDGET["root_reserve_bytes"]:
        raise StorageError("production_root_reserve_insufficient")
    return {
        "data_free_bytes": data_free,
        "root_free_bytes": root_free,
        "required_data_free_bytes": required,
    }


def image_identity(image: str, size: int, expected_inode: list[int] | None = None) -> dict:
    path = local(image)
    directory(path.parent)
    item = path.lstat()
    if (
        not stat.S_ISREG(item.st_mode)
        or item.st_nlink != 1
        or item.st_uid != 0
        or stat.S_IMODE(item.st_mode) != 0o600
        or item.st_size != size
        or item.st_blocks * 512 < size
        or expected_inode is not None
        and [item.st_dev, item.st_ino] != expected_inode
    ):
        raise StorageError("storage_image_identity_invalid")
    return {
        "image": image,
        "bytes": size,
        "inode": [item.st_dev, item.st_ino],
        "allocated_bytes": item.st_blocks * 512,
    }


def mounted(target_path: str) -> dict | None:
    raw = command(
        [
            "findmnt",
            "--json",
            "--mountpoint",
            target_path,
            "--output",
            "TARGET,SOURCE,FSTYPE,UUID,OPTIONS",
        ],
        missing=True,
    )
    if not raw:
        return None
    records = json.loads(raw).get("filesystems")
    if (
        not isinstance(records, list)
        or len(records) != 1
        or records[0].get("target") != target_path
    ):
        raise StorageError("storage_mount_ambiguous")
    return records[0]


def verify_volume(record: dict, mountpoint: str) -> dict:
    identity = image_identity(record["image"], record["bytes"], record.get("inode"))
    item = mounted(mountpoint)
    if (
        item is None
        or item.get("fstype") != "ext4"
        or item.get("uuid") != record["uuid"]
        or not re.fullmatch(r"/dev/loop[0-9]+", item.get("source", ""))
        or not REQUIRED_OPTIONS.issubset(set(item.get("options", "").split(",")))
        or "ro" in item.get("options", "").split(",")
    ):
        raise StorageError("storage_mount_identity_invalid")
    backing = command(["losetup", "--noheadings", "--output", "BACK-FILE", item["source"]])
    if backing != record["image"]:
        raise StorageError("storage_loop_backing_mismatch")
    return {**record, **identity, "device": item["source"], "mountpoint": mountpoint}


def legacy_volumes() -> dict:
    result = {}
    for name, spec in VOLUMES.items():
        record = image_identity(spec["old_image"], spec["old_bytes"])
        record["uuid"] = spec["old_uuid"]
        result[name] = verify_volume(record, spec["target"])
        content = read_file(local("/etc/systemd/system/" + spec["unit"])).decode()
        if (
            "Managed by SUDO" not in content
            or content.splitlines().count("What=" + spec["old_image"]) != 1
            or content.splitlines().count("Where=" + spec["target"]) != 1
        ):
            raise StorageError("legacy_mount_unit_not_recognized")
    return result


def mount_unit(name: str, image: str) -> bytes:
    spec = VOLUMES[name]
    return (
        "# Managed by SUDO production storage.\n[Unit]\n"
        f"Description=SUDO production bounded {name} filesystem\n"
        "After=srv-mirror.mount\nRequires=srv-mirror.mount\nBindsTo=srv-mirror.mount\n"
        f"ConditionPathIsMountPoint=/srv/mirror\nBefore={spec['before']}\n\n"
        f"[Mount]\nWhat={image}\nWhere={spec['target']}\nType=ext4\n"
        "Options=loop,nodev,nosuid,noexec\nTimeoutSec=60\n\n"
        "[Install]\nWantedBy=local-fs.target\n"
    ).encode()


def config_contents(volumes: dict) -> dict[str, bytes]:
    contents = {
        "/etc/systemd/system/" + spec["unit"]: mount_unit(name, volumes[name]["image"])
        for name, spec in VOLUMES.items()
    }
    for path, template in DROPINS.items():
        contents[path] = (Path(__file__).parent / template).read_bytes()
    return contents


def snapshot_configs() -> dict:
    snapshots = {}
    for path in CONFIG_PATHS:
        file = local(path)
        directory(file.parent, create=True)
        if file.exists() or file.is_symlink():
            content = read_file(file)
            snapshots[path] = {
                "content": base64.b64encode(content).decode(),
                "mode": stat.S_IMODE(file.lstat().st_mode),
            }
        else:
            snapshots[path] = None
    return snapshots


def restore_configs(snapshots: dict) -> None:
    if set(snapshots) != set(CONFIG_PATHS):
        raise StorageError("invalid_transaction_configuration_paths")
    for path, original in snapshots.items():
        file = local(path)
        if original is None:
            if file.exists() or file.is_symlink():
                read_file(file)
                file.unlink()
                physical_storage.sync_parent(file.parent)
        else:
            atomic(file, base64.b64decode(original["content"], validate=True), original["mode"])


def unchanged_configs(snapshots: dict) -> None:
    for path, original in snapshots.items():
        file = local(path)
        exists = file.exists() or file.is_symlink()
        if original is None:
            if exists:
                raise StorageError("storage_configuration_changed_during_copy")
        elif (
            not exists
            or read_file(file) != base64.b64decode(original["content"], validate=True)
            or stat.S_IMODE(file.lstat().st_mode) != original["mode"]
        ):
            raise StorageError("storage_configuration_changed_during_copy")


def journal_path(transaction: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{32}", transaction):
        raise StorageError("invalid_storage_transaction")
    return local(STATE) / transaction / "journal.json"


def save(journal: dict) -> None:
    write_json(journal_path(journal["transaction"]), journal)


def validate_journal(journal: dict) -> None:
    transaction = journal["transaction"]
    journal_path(transaction)
    if journal.get("format") != 1 or journal.get("budget") != BUDGET:
        raise StorageError("invalid_storage_journal")
    if set(journal["old"]) != set(VOLUMES) or set(journal["configs"]) != set(CONFIG_PATHS):
        raise StorageError("invalid_storage_journal")
    for name, spec in VOLUMES.items():
        old = journal["old"][name]
        if (old["image"], old["bytes"], old["uuid"]) != (
            spec["old_image"],
            spec["old_bytes"],
            spec["old_uuid"],
        ):
            raise StorageError("invalid_legacy_volume_journal")
        new = journal.get("new", {}).get(name)
        if new and (
            new["image"] != new_image_path(name, transaction)
            or new["bytes"] != BUDGET[name + "_bytes"]
        ):
            raise StorageError("invalid_new_volume_journal")


def new_image_path(name: str, transaction: str) -> str:
    return f"{IMAGE_DIRECTORY}/{name}-production-{transaction}.ext4"


def create_image(name: str, journal: dict) -> dict:
    image = new_image_path(name, journal["transaction"])
    size = BUDGET[name + "_bytes"]
    path = local(image)
    directory(path.parent)
    # O_EXCL is the only path into mkfs: an existing file is never adopted/formatted.
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        identity = os.fstat(stream.fileno())
        record = {"image": image, "bytes": size, "inode": [identity.st_dev, identity.st_ino]}
        journal["new"][name] = record
        journal["phase"] = "allocating_" + name
        save(journal)
        os.posix_fallocate(stream.fileno(), 0, size)
        os.fsync(stream.fileno())
    image_identity(image, size, record["inode"])
    journal["phase"] = "formatting_" + name
    save(journal)
    command(
        [
            "mkfs.ext4",
            "-F",
            "-E",
            "nodiscard,lazy_itable_init=0,lazy_journal_init=0",
            "-m",
            "0",
            "-L",
            "sudo" + name + "-prod",
            image,
        ],
        timeout=1200,
    )
    # Keep the physical reservation even if mkfs changed the extent allocation.
    command(["fallocate", "-l", str(size), image], timeout=1200)
    image_identity(image, size, record["inode"])
    if command(["blkid", "-p", "-s", "TYPE", "-o", "value", image]) != "ext4":
        raise StorageError("new_image_filesystem_invalid")
    record["uuid"] = command(["blkid", "-p", "-s", "UUID", "-o", "value", image])
    if not re.fullmatch(r"[0-9a-f-]{36}", record["uuid"]):
        raise StorageError("new_image_uuid_invalid")
    save(journal)
    return record


def temporary_mount(journal: dict, name: str) -> str:
    return f"{STATE}/{journal['transaction']}/{name}-copy"


def migrate_files(name: str, journal: dict, *, refresh: bool = False) -> None:
    destination = temporary_mount(journal, name)
    directory(local(destination), create=True, private=True)
    if mounted(destination) is not None:
        raise StorageError("unexpected_migration_mount")
    record = journal["new"][name]
    journal["phase"] = "copying_" + name
    save(journal)
    command(["mount", "-o", "loop,nodev,nosuid,noexec", record["image"], destination])
    try:
        verify_volume(record, destination)
        verify_volume(journal["old"][name], VOLUMES[name]["target"])
        arguments = ["rsync", "-aHAXx", "--numeric-ids"]
        source = VOLUMES[name]["target"] + "/"
        # A resumed target may contain files removed from the old authoritative
        # volume since the failed attempt. Only the verified copy is refreshed.
        copy_options = ["--checksum", "--delete"] if refresh else []
        command([*arguments, *copy_options, source, destination + "/"], timeout=1200)
        differences = command(
            [
                *arguments,
                "--checksum",
                "--dry-run",
                "--delete",
                "--itemize-changes",
                source,
                destination + "/",
            ],
            timeout=1200,
        )
        if differences:
            raise StorageError("storage_copy_verification_failed")
        command(["sync", "-f", destination])
    finally:
        command(["umount", destination])


def recover(journal: dict) -> dict:
    validate_journal(journal)
    target()
    require_quiescent()
    verify_writer_gates()
    if journal["phase"] == "committed":
        return {"result": "unchanged", "phase": journal["phase"]}
    for name in VOLUMES:
        path = temporary_mount(journal, name)
        if mounted(path) is not None:
            verify_volume(journal["new"][name], path)
            command(["umount", path])
    if journal.get("switch_started"):
        for name, spec in VOLUMES.items():
            item = mounted(spec["target"])
            if item is not None:
                expected = (
                    journal["new"][name]
                    if item.get("uuid") == journal["new"][name]["uuid"]
                    else journal["old"][name]
                )
                verify_volume(expected, spec["target"])
                command(["systemctl", "stop", spec["unit"]])
        restore_configs(journal["configs"])
        command(["systemctl", "daemon-reload"])
        for name, spec in VOLUMES.items():
            command(["systemctl", "start", spec["unit"]])
            verify_volume(journal["old"][name], spec["target"])
    journal["phase"] = "rolled_back"
    save(journal)
    pending = local(STATE) / "pending.json"
    if pending.exists():
        pending.unlink()
        physical_storage.sync_parent(pending.parent)
    return {
        "result": "rolled_back",
        "transaction": journal["transaction"],
        "retained_new_images": [item["image"] for item in journal["new"].values()],
    }


def verify_manifest(manifest: dict) -> dict:
    validate_journal(manifest)
    if manifest["phase"] != "committed" or set(manifest["new"]) != set(VOLUMES):
        raise StorageError("production_storage_not_committed")
    target()
    verify_writer_gates()
    volumes = {
        name: verify_volume(manifest["new"][name], spec["target"]) for name, spec in VOLUMES.items()
    }
    for path, expected in config_contents(manifest["new"]).items():
        if read_file(local(path)) != expected:
            raise StorageError("production_storage_configuration_drift")
    for name, spec in VOLUMES.items():
        fragment = command(
            ["systemctl", "show", spec["unit"], "--property=FragmentPath", "--value"]
        )
        dropins = command(["systemctl", "show", spec["unit"], "--property=DropInPaths", "--value"])
        if fragment != str(local("/etc/systemd/system/" + spec["unit"])) or dropins:
            raise StorageError("production_mount_effective_configuration_drift")
        properties = command(["systemctl", "show", spec["unit"], "--property=What", "--value"])
        # systemd reports the active kernel loop device on this host, while an
        # inactive unit reports its configured image. Both must bind to the
        # exact image/UUID/inode already verified above; arbitrary loops fail.
        if properties not in (manifest["new"][name]["image"], volumes[name]["device"]):
            raise StorageError("production_mount_effective_configuration_drift")
        for dependency in ("Requires", "BindsTo"):
            actual = command(
                ["systemctl", "show", spec["unit"], "--property=" + dependency, "--value"]
            )
            if "srv-mirror.mount" not in actual.split():
                raise StorageError("production_mount_dependency_missing")
    for unit, required in (
        ("sudo-apt-maintenance.service", ("shrink 180G -f",)),
        (
            "prometheus.service",
            ("--storage.tsdb.retention.size=6GB", "--storage.tsdb.retention.time=30d"),
        ),
    ):
        actual = command(["systemctl", "show", unit, "--property=ExecStart", "--value"])
        if any(value not in actual for value in required):
            raise StorageError("production_retention_effective_configuration_drift")
    return {
        "result": "verified",
        "transaction": manifest["transaction"],
        "source_commit": manifest["source_commit"],
        "budget": BUDGET,
        "volumes": volumes,
        "capacity": capacity(allocate=False),
        "data_uuid": runtime_profile.MIRROR_DATA_UUID,
        "old_images_retained": [record["image"] for record in manifest["old"].values()],
    }


def verify() -> dict:
    target()
    directory(local(STATE), private=True)
    manifest = json.loads(read_file(local(STATE) / "current.json"))
    result = verify_manifest(manifest)
    pending = local(STATE) / "pending.json"
    if pending.exists():
        if json.loads(read_file(pending)) != {"transaction": manifest["transaction"]}:
            raise StorageError("pending_storage_transaction_mismatch")
        result["cleanup_warnings"] = ["committed_transaction_cleanup_pending"]
    return result


def complete_committed_cleanup() -> dict:
    """Under migration_lock, settle a committed transaction after interruption."""
    result = verify()
    pending = local(STATE) / "pending.json"
    if not pending.exists():
        return result
    # verify() binds the pending marker to this verified committed layout. Do
    # not leave writers permanently gated after a post-commit cleanup failure.
    manifest = runtime_profile.unique_json(read_file(local(STATE) / "current.json").decode())
    try:
        save(manifest)
        pending.unlink()
        physical_storage.sync_parent(pending.parent)
    except (OSError, StorageError):
        result["cleanup_warnings"] = ["committed_transaction_cleanup_pending"]
    else:
        result.pop("cleanup_warnings", None)
    return result


def prepare() -> dict:
    """Read-only readiness check; no directories, image files or units are changed."""
    identity = target()
    require_utilities()
    require_quiescent()
    if (local(STATE) / "current.json").exists():
        return verify()
    if (local(STATE) / "pending.json").exists():
        raise StorageError("pending_storage_transaction_requires_recovery")
    return {
        "result": "ready",
        "profile": identity,
        "budget": BUDGET,
        "capacity": capacity(allocate=True),
        "old_volumes": legacy_volumes(),
    }


def execute_transaction(journal: dict, *, create_images: bool) -> dict:
    transaction = journal["transaction"]
    cleanup = []
    try:
        save(journal)
        for name in VOLUMES:
            if create_images:
                create_image(name, journal)
                migrate_files(name, journal)
            else:
                reusable_image(journal["new"][name])
                migrate_files(name, journal, refresh=True)
        require_quiescent()
        target()
        unchanged_configs(journal["configs"])
        journal.update(phase="switching", switch_started=True)
        save(journal)
        for spec in VOLUMES.values():
            command(["systemctl", "stop", spec["unit"]])
            if mounted(spec["target"]) is not None:
                raise StorageError("legacy_mount_still_active")
        for path, content in config_contents(journal["new"]).items():
            atomic(local(path), content, 0o644)
        command(["systemctl", "daemon-reload"])
        for spec in VOLUMES.values():
            command(["systemctl", "start", spec["unit"]])
        journal["phase"] = "committed"
        result = verify_manifest(journal)
        # current.json is the commit point; incomplete cleanup cannot undo it.
        write_json(local(STATE) / "current.json", journal)
    except BaseException as error:
        current = local(STATE) / "current.json"
        # Rename may succeed before fsync reports failure. Never roll back
        # storage whose durable commit marker is already visible.
        if current.exists():
            committed = json.loads(read_file(current))
            if committed.get("transaction") != transaction:
                raise StorageError("unexpected_storage_commit_operator_review_required") from error
            result = verify_manifest(committed)
            return {
                **result,
                "result": "configured",
                "cleanup_warnings": ["commit_cleanup_pending"],
            }
        journal["phase"] = "failed"
        journal["failure_reason"] = (
            str(error)
            if isinstance(error, (StorageError, runtime_profile.ProfileError))
            else type(error).__name__
        )
        try:
            save(journal)
            recover(journal)
        except BaseException:  # noqa: BLE001 - report interrupted recovery distinctly.
            raise StorageError(
                "production_storage_rollback_failed_operator_review_required:" + transaction
            ) from error
        raise StorageError("production_storage_failed_rolled_back:" + transaction) from error
    try:
        save(journal)
        (local(STATE) / "pending.json").unlink()
        physical_storage.sync_parent(local(STATE))
    except (OSError, StorageError):
        cleanup.append("transaction_cleanup_pending")
    return {**result, "result": "configured", "cleanup_warnings": cleanup}


def apply(commit: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise StorageError("full_source_commit_required")
    target()
    with migration_lock():
        directory(local(STATE), create=True, private=True)
        if (local(STATE) / "current.json").exists():
            return complete_committed_cleanup()
        if (local(STATE) / "pending.json").exists():
            raise StorageError("pending_storage_transaction_requires_recovery")
        require_utilities()
        require_quiescent()
        capacity(allocate=True)
        old = legacy_volumes()
        install_writer_gates()
        transaction = uuid.uuid4().hex
        directory(local(STATE) / transaction, create=True, private=True)
        journal = {
            "format": 1,
            "transaction": transaction,
            "source_commit": commit,
            "budget": BUDGET,
            "phase": "prepared",
            "switch_started": False,
            "old": old,
            "new": {},
            "configs": snapshot_configs(),
        }
        save(journal)
        write_json(local(STATE) / "pending.json", {"transaction": transaction})
        return execute_transaction(journal, create_images=True)


def reusable_image(record: dict) -> None:
    inode = record.get("inode")
    if (
        not isinstance(inode, list)
        or len(inode) != 2
        or any(type(number) is not int or number < 0 for number in inode)
        or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            record.get("uuid", ""),
        )
    ):
        raise StorageError("resumable_image_identity_incomplete")
    image_identity(record["image"], record["bytes"], inode)
    if command(["losetup", "--associated", record["image"], "--noheadings", "--output", "NAME"]):
        raise StorageError("resumable_image_already_attached")
    if (
        command(["blkid", "-p", "-s", "TYPE", "-o", "value", record["image"]]) != "ext4"
        or command(["blkid", "-p", "-s", "UUID", "-o", "value", record["image"]]) != record["uuid"]
    ):
        raise StorageError("resumable_image_filesystem_identity_changed")


def preserve_resume_history(transaction: str, original: bytes) -> dict:
    path = journal_path(transaction).parent / ("resume-before-" + uuid.uuid4().hex + ".json")
    directory(path.parent, private=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(original)
        stream.flush()
        os.fsync(stream.fileno())
    physical_storage.sync_parent(path.parent)
    return {"file": path.name, "sha256": hashlib.sha256(original).hexdigest()}


def resume(transaction: str, commit: str) -> dict:
    """Reuse complete rolled-back images without formatting or allocating again."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise StorageError("full_source_commit_required")
    journal_file = journal_path(transaction)
    target()
    with migration_lock():
        directory(local(STATE), private=True)
        directory(journal_file.parent, private=True)
        if (local(STATE) / "current.json").exists():
            raise StorageError("committed_storage_cannot_be_resumed")
        if (local(STATE) / "pending.json").exists():
            raise StorageError("pending_storage_transaction_requires_recovery")
        original = read_file(journal_file)
        journal = runtime_profile.unique_json(original.decode())
        validate_journal(journal)
        if (
            journal["transaction"] != transaction
            or journal["phase"] != "rolled_back"
            or set(journal["new"]) != set(VOLUMES)
            or not re.fullmatch(r"[0-9a-f]{40}", journal.get("source_commit", ""))
        ):
            raise StorageError("complete_rolled_back_transaction_required")
        require_utilities()
        require_quiescent()
        verify_writer_gates()
        capacity(allocate=True, reuse_images=True)
        legacy_volumes()
        unchanged_configs(journal["configs"])
        for name, spec in VOLUMES.items():
            verify_volume(journal["old"][name], spec["target"])
            if mounted(temporary_mount(journal, name)) is not None:
                raise StorageError("unexpected_migration_mount")
            reusable_image(journal["new"][name])
        history = journal.get("resume_history", [])
        if not isinstance(history, list) or len(history) >= 32:
            raise StorageError("invalid_resume_history")
        preserved = preserve_resume_history(transaction, original)
        journal.update(
            phase="resuming",
            switch_started=False,
            source_commit=commit,
            initial_source_commit=journal.get("initial_source_commit", journal["source_commit"]),
            resume_history=[*history, preserved],
        )
        # Pending first: if interrupted before the updated journal is persisted,
        # the old rolled-back journal is still sufficient for explicit recovery.
        write_json(local(STATE) / "pending.json", {"transaction": transaction})
        return execute_transaction(journal, create_images=False)


def rollback(transaction: str) -> dict:
    target()
    with migration_lock():
        directory(local(STATE), private=True)
        if (local(STATE) / "current.json").exists():
            raise StorageError("committed_storage_cannot_be_rolled_back")
        pending = json.loads(read_file(local(STATE) / "pending.json"))
        if pending != {"transaction": transaction}:
            raise StorageError("pending_transaction_mismatch")
        return recover(json.loads(read_file(journal_path(transaction))))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--apply", action="store_true")
    modes.add_argument("--prepare", action="store_true")
    modes.add_argument("--verify", action="store_true")
    modes.add_argument("--rollback", action="store_true")
    modes.add_argument("--resume", metavar="TRANSACTION")
    parser.add_argument("--commit")
    parser.add_argument("--transaction")
    args = parser.parse_args()
    physical_storage.install_interrupt_handlers()
    try:
        result = (
            apply(args.commit or "")
            if args.apply
            else rollback(args.transaction or "")
            if args.rollback
            else resume(args.resume, args.commit or "")
            if args.resume is not None
            else prepare()
            if args.prepare
            else verify()
        )
    except (
        OSError,
        ValueError,
        KeyError,
        StorageError,
        physical_storage.StorageError,
        runtime_profile.ProfileError,
        subprocess.SubprocessError,
    ) as error:
        reason = (
            str(error)
            if isinstance(
                error, (StorageError, physical_storage.StorageError, runtime_profile.ProfileError)
            )
            else "production_storage_unavailable"
        )
        print(json.dumps({"result": "refused", "reason": reason}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
