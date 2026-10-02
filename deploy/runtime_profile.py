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
DEVELOPMENT_ISO_BYTES = 10 * 1024**3
CI_ISO_BYTES = 4 * 1024**3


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


def validate_profile(profile: str, commit: str | None, iso_size_bytes: int | None = None) -> dict:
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
    if profile == "development":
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
        managed_release(commit or "")
        if iso_size_bytes not in (None, CI_ISO_BYTES):
            raise ProfileError("ci_capacity_is_fixed")
        size = CI_ISO_BYTES
    else:
        raise ProfileError("unsupported_profile")
    return {"profile": profile, "iso_size_bytes": size, "system_reserve_bytes": 2 * 1024**3}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("development", "ci-reduced"), default="development")
    parser.add_argument("--commit")
    parser.add_argument("--iso-size-bytes", type=int)
    arguments = parser.parse_args()
    try:
        result = validate_profile(arguments.profile, arguments.commit, arguments.iso_size_bytes)
    except (OSError, ValueError, ProfileError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, ProfileError) else "host_identity_unavailable"
        print(json.dumps({"result": "refused", "reason": reason}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
