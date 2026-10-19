"""Validate the explicit host boundary before runtime provisioning mutations."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess


ROOT = Path("/")
ROOT_UID = 0
ROOT_GID = 0
DEVELOPMENT_IPV4 = "45.77.174.139"
DEVELOPMENT_INTERFACE = "enp1s0"
DEVELOPMENT_VM_UUID = "412c3562-01b6-4e56-a234-4067b4167636"
DEVELOPMENT_ROOT_UUID = "31e8acb0-61fe-4b3a-bce7-7b9d9dd61057"
DEVELOPMENT_ISO_BYTES = 10 * 1024**3
CI_ISO_BYTES = 4 * 1024**3
DEFAULT_PROFILE = "development"
MIRROR_IPV4 = "89.23.82.43"
MIRROR_INTERFACE = "eth0"
MIRROR_VM_UUID = "d42228d9-9d34-4d33-acbc-a05a4af26eef"
MIRROR_ROOT_UUID = "796f4e79-26cc-4520-bc07-f924f3293952"
MIRROR_DATA_UUID = "6ed79e36-f568-4a0d-afe7-dbab869b144f"
MIRROR_ISO_BYTES = 450 * 1024**3


class ProfileError(RuntimeError):
    pass


def require_privileged_host() -> None:
    if os.name != "posix" or os.geteuid() != 0:
        raise ProfileError("root_linux_required")


def command(arguments: list[str]) -> str:
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=15, check=False)
    if result.returncode:
        raise ProfileError("host_probe_failed")
    return result.stdout.strip()


def unique_json(raw: str):
    def pairs(items):
        result = {}
        for name, value in items:
            if name in result:
                raise ProfileError("duplicate_marker_field")
            result[name] = value
        return result

    return json.loads(raw, object_pairs_hook=pairs)


def root_file(path: Path, *, mode: int | None = None, limit: int = 16384) -> bytes:
    metadata = path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_uid != ROOT_UID
        or metadata.st_gid != ROOT_GID
        and mode is not None
        or metadata.st_mode & 0o022
        or mode is not None
        and stat.S_IMODE(metadata.st_mode) != mode
        or metadata.st_size > limit
    ):
        raise ProfileError("unsafe_identity_file")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise ProfileError("identity_file_changed")
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise ProfileError("identity_file_too_large")
    return content


def managed_release(commit: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ProfileError("full_commit_required")
    current = ROOT / "opt/sudo/current"
    releases = ROOT / "opt/sudo/releases"
    if not current.is_symlink():
        raise ProfileError("managed_release_required")
    final = current.resolve(strict=True)
    if final.parent != releases or final.name != commit:
        raise ProfileError("installed_release_mismatch")
    for path in (ROOT / "opt", ROOT / "opt/sudo", releases, final):
        metadata = path.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != ROOT_UID
            or metadata.st_mode & 0o022
        ):
            raise ProfileError("unsafe_release_directory")
    lines = root_file(final / "release.env").decode().splitlines()
    entries = [line for line in lines if line.startswith("SUDO_COMMIT=")]
    if entries != ["SUDO_COMMIT=" + commit]:
        raise ProfileError("installed_commit_mismatch")


def root_directory(path: Path) -> None:
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != ROOT_UID
        or metadata.st_mode & 0o022
    ):
        raise ProfileError("unsafe_mirror_mount_directory")


def mirror_system_identity() -> dict:
    """Bind management recovery to this VM and root, independently of data readiness."""
    addresses = unique_json(command(["ip", "-j", "-4", "address", "show", "scope", "global"]))
    if not isinstance(addresses, list) or not any(
        isinstance(interface, dict)
        and interface.get("ifname") == MIRROR_INTERFACE
        and isinstance(interface.get("addr_info"), list)
        and any(
            isinstance(address, dict)
            and address.get("local") == MIRROR_IPV4
            and address.get("family") == "inet"
            and address.get("scope") == "global"
            for address in interface.get("addr_info", [])
        )
        for interface in addresses
    ):
        raise ProfileError("mirror_host_address_invalid")
    if (
        root_file(ROOT / "sys/class/dmi/id/product_uuid", limit=4096).decode().strip().lower()
        != MIRROR_VM_UUID
    ):
        raise ProfileError("mirror_vm_identity_invalid")
    return mirror_mount("/", "/dev/sda1", MIRROR_ROOT_UUID)


def mirror_mount(target: str, device: str, uuid: str) -> dict:
    payload = unique_json(
        command(
            [
                "findmnt",
                "--json",
                "--bytes",
                "--mountpoint",
                target,
                "--output",
                "TARGET,SOURCE,FSTYPE,UUID,MAJ:MIN,OPTIONS",
            ]
        )
    )
    rows = payload.get("filesystems") if isinstance(payload, dict) else None
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise ProfileError("mirror_mount_identity_invalid")
    row = rows[0]
    if (
        row.get("target") != target
        or row.get("source") != device
        or row.get("fstype") != "ext4"
        or row.get("uuid") != uuid
        or not isinstance(row.get("maj:min"), str)
        or not re.fullmatch(r"[0-9]+:[0-9]+", row["maj:min"])
        or not isinstance(row.get("options"), str)
        or "rw" not in row["options"].split(",")
        or "ro" in row["options"].split(",")
    ):
        raise ProfileError("mirror_mount_identity_invalid")
    return row


def mirror_identity() -> dict:
    """Identify the existing partition; this guard never creates or formats storage."""
    system = mirror_system_identity()
    for path in (ROOT / "srv", ROOT / "srv/mirror"):
        root_directory(path)
    mounts = [system, mirror_mount("/srv/mirror", "/dev/sda2", MIRROR_DATA_UUID)]
    if mounts[0]["maj:min"] == mounts[1]["maj:min"]:
        raise ProfileError("mirror_data_must_be_distinct")
    payload = unique_json(
        command(
            [
                "lsblk",
                "--json",
                "--bytes",
                "--paths",
                "--output",
                "NAME,TYPE,SIZE,FSTYPE,UUID,MAJ:MIN",
                "/dev/sda",
            ]
        )
    )
    devices = payload.get("blockdevices") if isinstance(payload, dict) else None
    if not isinstance(devices, list) or len(devices) != 1 or not isinstance(devices[0], dict):
        raise ProfileError("mirror_partition_identity_invalid")
    disk = devices[0]
    if (
        disk.get("name") != "/dev/sda"
        or disk.get("type") != "disk"
        or type(disk.get("size")) is not int
        or disk["size"] != 500 * 1024**3
    ):
        raise ProfileError("mirror_partition_identity_invalid")
    children = disk.get("children")
    # The existing disk also has its BIOS/EFI partitions. They are not storage targets.
    if not isinstance(children, list) or not 2 <= len(children) <= 128:
        raise ProfileError("mirror_partition_identity_invalid")
    for mount in mounts:
        matches = [
            row for row in children if isinstance(row, dict) and row.get("name") == mount["source"]
        ]
        if len(matches) != 1:
            raise ProfileError("mirror_partition_identity_invalid")
        partition = matches[0]
        if (
            partition.get("type") != "part"
            or partition.get("fstype") != "ext4"
            or partition.get("uuid") != mount["uuid"]
            or partition.get("maj:min") != mount["maj:min"]
            or type(partition.get("size")) is not int
            or partition["size"]
            != (MIRROR_ISO_BYTES if mount["target"] == "/srv/mirror" else 53551824896)
        ):
            raise ProfileError("mirror_partition_identity_invalid")
    return {
        "storage_mode": "existing-mount",
        "iso_mount": "/srv/mirror",
        "iso_uuid": MIRROR_DATA_UUID,
        "iso_device": "/dev/sda2",
        "storage_image_dir": "/srv/mirror/.sudo-storage",
        "network_interface": MIRROR_INTERFACE,
        "public_ipv4": MIRROR_IPV4,
    }


def validate_platform() -> None:
    require_privileged_host()
    release = dict(
        line.split("=", 1)
        for line in (ROOT / "etc/os-release").read_text().splitlines()
        if "=" in line
    )
    if (
        release.get("ID", "").strip('"') != "debian"
        or release.get("VERSION_ID", "").strip('"') != "13"
    ):
        raise ProfileError("debian_13_required")
    if (ROOT / "proc/1/comm").read_text().strip() != "systemd":
        raise ProfileError("real_systemd_required")
    if command(["dpkg", "--print-architecture"]) != "amd64":
        raise ProfileError("amd64_required")


def validate_management_rollback_target() -> None:
    """Data-mount failure must not prevent restoring this VM's administrative SSH."""
    validate_platform()
    mirror_system_identity()


def validate_development_management_rollback_target() -> None:
    """Bind DEV rollback to its VM and root without depending on application storage."""
    validate_platform()
    addresses = unique_json(command(["ip", "-j", "-4", "address", "show", "scope", "global"]))
    if not isinstance(addresses, list) or not any(
        isinstance(interface, dict)
        and interface.get("ifname") == DEVELOPMENT_INTERFACE
        and isinstance(interface.get("addr_info"), list)
        and any(
            isinstance(address, dict)
            and address.get("local") == DEVELOPMENT_IPV4
            and address.get("family") == "inet"
            and address.get("scope") == "global"
            for address in interface["addr_info"]
        )
        for interface in addresses
    ):
        raise ProfileError("development_host_address_invalid")
    if (
        root_file(ROOT / "sys/class/dmi/id/product_uuid", limit=4096).decode().strip().lower()
        != DEVELOPMENT_VM_UUID
    ):
        raise ProfileError("development_vm_identity_invalid")
    try:
        mirror_mount("/", "/dev/vda2", DEVELOPMENT_ROOT_UUID)
    except ProfileError:
        raise ProfileError("development_root_identity_invalid") from None


def _validate_profile(
    profile: str,
    commit: str | None,
    iso_size_bytes: int | None = None,
    *,
    pre_install: bool = False,
) -> dict:
    validate_platform()
    details = {}
    if profile in ("mirror-development", "production"):
        if iso_size_bytes not in (None, MIRROR_ISO_BYTES):
            raise ProfileError("mirror_capacity_is_fixed")
        details = mirror_identity()
        if profile == "production":
            details.update(environment="production", public_base_url="https://sudo.kevin.moe")
        if commit is not None:
            managed_release(commit)
        size = MIRROR_ISO_BYTES
    elif profile == "development":
        if iso_size_bytes not in (None, DEVELOPMENT_ISO_BYTES):
            raise ProfileError("development_capacity_is_fixed")
        addresses = unique_json(command(["ip", "-j", "-4", "address", "show", "scope", "global"]))
        if not any(
            address.get("local") == DEVELOPMENT_IPV4
            for interface in addresses
            for address in interface.get("addr_info", [])
        ):
            raise ProfileError("development_host_identity_invalid")
        if commit is not None:
            managed_release(commit)
        size = DEVELOPMENT_ISO_BYTES
    elif profile == "ci-reduced":
        marker = ROOT / "run/sudo-recovery-ci.json"
        run = marker.parent.lstat()
        if not stat.S_ISDIR(run.st_mode) or run.st_uid != ROOT_UID or run.st_mode & 0o022:
            raise ProfileError("unsafe_marker_directory")
        content = unique_json(root_file(marker, mode=0o600, limit=1024).decode())
        if (
            content != {"profile": "ci-reduced", "format": 1}
            or type(content.get("format")) is not int
        ):
            raise ProfileError("ci_marker_invalid")
        if command(["systemd-detect-virt", "--vm"]) not in ("qemu", "kvm"):
            raise ProfileError("qemu_guest_required")
        if not pre_install:
            managed_release(commit or "")
        if iso_size_bytes not in (None, CI_ISO_BYTES):
            raise ProfileError("ci_capacity_is_fixed")
        size = CI_ISO_BYTES
    else:
        raise ProfileError("unsupported_profile")
    return {
        "profile": profile,
        "iso_size_bytes": size,
        "system_reserve_bytes": 2 * 1024**3,
        **details,
    }


def validate_profile(profile: str, commit: str | None, iso_size_bytes: int | None = None) -> dict:
    return _validate_profile(profile, commit, iso_size_bytes)


def validate_install_target(profile: str) -> dict:
    """Check a fresh target before a release exists; all host guards still apply."""
    return _validate_profile(profile, None, pre_install=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile",
        choices=("production", "mirror-development", "development", "ci-reduced"),
        default=DEFAULT_PROFILE,
    )
    identity = parser.add_mutually_exclusive_group()
    identity.add_argument("--commit")
    identity.add_argument("--pre-install", action="store_true")
    parser.add_argument("--iso-size-bytes", type=int)
    arguments = parser.parse_args()
    try:
        if arguments.pre_install and arguments.iso_size_bytes is not None:
            raise ProfileError("pre_install_capacity_override_forbidden")
        result = (
            validate_install_target(arguments.profile)
            if arguments.pre_install
            else validate_profile(arguments.profile, arguments.commit, arguments.iso_size_bytes)
        )
    except (OSError, ValueError, ProfileError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, ProfileError) else "host_identity_unavailable"
        print(json.dumps({"result": "refused", "reason": reason}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
