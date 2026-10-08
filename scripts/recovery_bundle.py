"""Bounded, encrypted application-state recovery for explicitly identified hosts."""

from __future__ import annotations

import argparse
import base64
import configparser
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import tarfile
import tempfile
import tomllib


DATABASE_LIMIT = 32 * 1024**2
CONFIG_LIMIT = 256 * 1024
ARCHIVE_LIMIT = DATABASE_LIMIT + 8 * CONFIG_LIMIT
SCHEMA_VERSION = 5
PROFILES = ("ci-reduced", "development", "mirror-development")
BASE = Path("/var/lib/sudo-recovery")
DATABASE = Path("/var/lib/sudo-mirror/state.sqlite3")
WRITERS = (
    "sudo-monitor",
    "sudo-packages",
    "sudo-metrics",
    "sudo-iso-discovery",
    "sudo-iso-worker",
    "sudo-iso-reconcile",
)
UNITS = tuple(name + suffix for suffix in (".timer", ".service") for name in WRITERS) + (
    "sudo-api.service",
)
RESTORE_UNITS = UNITS + ("nginx.service", "grafana-server.service", "wg-quick@wg-sudo-dev.service")
GUARD = (
    "# Managed by SUDO recovery.\n[Unit]\nConditionPathExists=!/var/lib/sudo-recovery/incomplete\n"
)


class RecoveryError(RuntimeError):
    pass


@dataclass(frozen=True)
class Entry:
    path: str
    user: str
    group: str
    mode: int
    required: bool = True


ENTRIES = {
    "state.sqlite3": Entry(str(DATABASE), "sudo-app", "sudo-app", 0o640),
    "app.env": Entry("/etc/sudo-mirror/app.env", "root", "sudo-app", 0o640),
    "iso.toml": Entry("/etc/sudo-mirror/iso.toml", "root", "sudo-app", 0o640),
    "basic-auth": Entry("/etc/nginx/sudo-development.htpasswd", "root", "www-data", 0o640),
    "grafana-admin-password": Entry(
        "/etc/sudo-observability/secrets/grafana-admin-password", "root", "root", 0o600, False
    ),
    "grafana-secret-key": Entry(
        "/etc/sudo-observability/secrets/grafana-secret-key", "root", "root", 0o600, False
    ),
    "management-wireguard": Entry("/etc/wireguard/wg-sudo-dev.conf", "root", "root", 0o600, False),
    "management-ssh": Entry(
        "/etc/ssh/sshd_config.d/00-sudo-management.conf", "root", "root", 0o600, False
    ),
}


def checked_json(content: bytes):
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise RecoveryError("duplicate_json_field")
            result[key] = value
        return result

    try:
        return json.loads(
            content,
            object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(RecoveryError("invalid_json_number")),
        )
    except (ValueError, UnicodeError) as error:
        raise RecoveryError("invalid_json") from error


def check_path(path: Path, *, leaf_exists=True) -> None:
    path = path.absolute()
    for parent in reversed(path.parents):
        metadata = parent.lstat()
        if not stat.S_ISDIR(metadata.st_mode):
            raise RecoveryError("unsafe_parent_directory")
    if leaf_exists or path.exists() or path.is_symlink():
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise RecoveryError("unsafe_regular_file")


def read_regular(path: Path, limit: int, *, private=False) -> bytes:
    check_path(path)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > limit:
            raise RecoveryError("file_type_or_size_invalid")
        if private and (
            metadata.st_uid != 0 or metadata.st_gid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise RecoveryError("private_file_permissions_invalid")
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise RecoveryError("file_size_limit_exceeded")
    return content


def sync_directory(path: Path) -> None:
    if os.name != "posix":
        return
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(path: Path, content: bytes, mode=0o600, uid=0, gid=0) -> None:
    check_path(path, leaf_exists=False)
    descriptor, temporary = tempfile.mkstemp(prefix=".recovery-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as target:
            os.fchmod(target.fileno(), mode)
            os.fchown(target.fileno(), uid, gid)
            target.write(content)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def command(arguments: list[str], *, timeout=120) -> str:
    try:
        result = subprocess.run(
            arguments, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RecoveryError("required_command_failed") from error
    if result.returncode:
        raise RecoveryError("required_command_failed")
    return result.stdout.strip()


def load_runtime_profile():
    path = Path(__file__).resolve().parents[1] / "deploy" / "runtime_profile.py"
    spec = importlib.util.spec_from_file_location("sudo_recovery_runtime_profile", path)
    if spec is None or spec.loader is None:
        raise RecoveryError("runtime_profile_unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_host(profile: str, commit: str) -> None:
    if profile == "mirror-development":
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise RecoveryError("full_commit_required")
        runtime_profile = load_runtime_profile()
        try:
            runtime_profile.validate_profile(profile, commit)
        except runtime_profile.ProfileError as error:
            raise RecoveryError(str(error)) from None
        return
    if os.name != "posix" or os.geteuid() != 0:
        raise RecoveryError("root_linux_required")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise RecoveryError("full_commit_required")
    release = dict(
        line.split("=", 1)
        for line in Path("/etc/os-release").read_text().splitlines()
        if "=" in line
    )
    if (
        release.get("ID", "").strip('"') != "debian"
        or release.get("VERSION_ID", "").strip('"') != "13"
    ):
        raise RecoveryError("debian_13_required")
    if Path("/proc/1/comm").read_text().strip() != "systemd":
        raise RecoveryError("real_systemd_required")
    if profile == "ci-reduced":
        marker = checked_json(read_regular(Path("/run/sudo-recovery-ci.json"), 1024, private=True))
        if marker != {"profile": "ci-reduced", "format": 1} or command(
            ["systemd-detect-virt", "--vm"]
        ) not in {"qemu", "kvm"}:
            raise RecoveryError("ci_guest_identity_invalid")
    elif profile == "development":
        addresses = checked_json(
            command(["ip", "-j", "-4", "address", "show", "scope", "global"]).encode()
        )
        if not any(
            address.get("local") == "45.77.174.139"
            for item in addresses
            for address in item.get("addr_info", [])
        ):
            raise RecoveryError("development_host_identity_invalid")
    else:
        raise RecoveryError("unsupported_profile")
    current = Path("/opt/sudo/current")
    final = current.resolve(strict=True)
    if (
        not current.is_symlink()
        or final.parent != Path("/opt/sudo/releases")
        or final.name != commit
        or final.stat().st_uid != 0
        or final.stat().st_mode & 0o022
    ):
        raise RecoveryError("installed_release_identity_invalid")
    content = read_regular(final / "release.env", CONFIG_LIMIT).decode()
    if f"SUDO_COMMIT={commit}" not in content.splitlines():
        raise RecoveryError("installed_commit_mismatch")


def private_directory(path: Path) -> None:
    if path.is_symlink() or path.exists() and not path.is_dir():
        raise RecoveryError("unsafe_private_directory")
    path.mkdir(mode=0o700, exist_ok=True)
    metadata = path.lstat()
    if metadata.st_uid != 0 or metadata.st_gid != 0 or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise RecoveryError("private_directory_permissions_invalid")
    for parent in path.parents:
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise RecoveryError("unsafe_parent_directory")


@contextmanager
def operation_lock():
    import fcntl

    private_directory(BASE)
    handles = []
    try:
        for path in (BASE / "operation.lock", Path("/var/lib/sudo-deploy/deploy.lock")):
            check_path(path, leaf_exists=False)
            descriptor = os.open(
                path, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600
            )
            handles.append(descriptor)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RecoveryError("another_operation_running") from error
        yield
    finally:
        for descriptor in reversed(handles):
            os.close(descriptor)


def unit_states(units=None) -> dict[str, bool]:
    states = {}
    for unit in UNITS if units is None else units:
        result = subprocess.run(
            ["systemctl", "show", unit, "--property=LoadState", "--property=ActiveState"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if properties.get("LoadState") == "not-found":
            continue
        if (
            result.returncode
            or properties.get("LoadState") != "loaded"
            or properties.get("ActiveState")
            not in {"active", "inactive", "failed", "activating", "deactivating", "reloading"}
        ):
            raise RecoveryError("unit_state_unknown")
        states[unit] = properties["ActiveState"] in {"active", "activating", "reloading"}
    return states


def stop_units(states: dict[str, bool]) -> None:
    for suffix in (".timer", ".service"):
        units = [name for name in states if name.endswith(suffix)]
        if units:
            command(["systemctl", "stop", *units])
    if any(unit_states(tuple(states)).values()):
        raise RecoveryError("writers_still_running")


def resume_units(states: dict[str, bool]) -> None:
    if states.get("sudo-api.service"):
        command(["systemctl", "start", "sudo-api.service"])
    timers = [name for name, active in states.items() if active and name.endswith(".timer")]
    if timers:
        command(["systemctl", "start", *timers])
    services = [
        name
        for name, active in states.items()
        if active
        and name.endswith(".service")
        and name != "sudo-api.service"
        and not states.get(name.removesuffix(".service") + ".timer")
    ]
    if services:
        command(["systemctl", "start", "--no-block", *services])


def validate_database(path: Path) -> dict:
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
        connection.execute("PRAGMA trusted_schema=OFF")
        if connection.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
            raise RecoveryError("database_schema_unsupported")
        if (
            connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
            or connection.execute("PRAGMA foreign_key_check").fetchall()
        ):
            raise RecoveryError("database_integrity_failed")
        # Only data/schema are accepted. Restoring executable SQLite schema is unnecessary.
        if connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view') OR upper(sql) LIKE '%CREATE VIRTUAL TABLE%'"
        ).fetchone():
            raise RecoveryError("database_executable_schema_rejected")
        counts = {
            name: connection.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
            for name in ("packages", "releases", "jobs", "alerts")
        }
        if counts["packages"] != 6 or counts["releases"] != 9:
            raise RecoveryError("database_catalog_invalid")
        for table in (
            "metric_cursors",
            "metric_daily",
            "metric_peak_buckets",
            "metric_rollup_state",
            "network_baseline",
            "network_daily",
        ):
            connection.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
        connection.execute("SELECT boot_id FROM network_baseline LIMIT 1").fetchone()
        return counts


def snapshot_database(source: Path, destination: Path) -> dict:
    # Read regular files through O_NOFOLLOW before SQLite opens the private copy.
    with tempfile.TemporaryDirectory(prefix="sqlite-", dir=destination.parent) as folder:
        snapshot = Path(folder) / "state.sqlite3"
        snapshot.write_bytes(read_regular(source, DATABASE_LIMIT))
        wal = Path(str(source) + "-wal")
        if wal.exists() or wal.is_symlink():
            Path(str(snapshot) + "-wal").write_bytes(read_regular(wal, DATABASE_LIMIT))
        with (
            closing(sqlite3.connect(snapshot)) as original,
            closing(sqlite3.connect(destination)) as copied,
        ):
            original.backup(copied)
        os.chmod(destination, 0o600)
    if destination.stat().st_size > DATABASE_LIMIT:
        raise RecoveryError("database_size_limit_exceeded")
    return validate_database(destination)


def validate_inventory(files: set[str]) -> None:
    if (
        not files <= set(ENTRIES)
        or not {name for name, entry in ENTRIES.items() if entry.required} <= files
    ):
        raise RecoveryError("bundle_inventory_invalid")
    if ("grafana-admin-password" in files) != ("grafana-secret-key" in files):
        raise RecoveryError("grafana_credentials_incomplete")
    if "management-ssh" in files and "management-wireguard" not in files:
        raise RecoveryError("management_configuration_incomplete")


def validate_configuration(contents: dict[str, bytes], profile: str) -> None:
    expected = {
        "SUDO_ENVIRONMENT": "development",
        "SUDO_STATE_DIR": "/var/lib/sudo-mirror",
        "SUDO_DB_PATH": "/var/lib/sudo-mirror/state.sqlite3",
        "SUDO_PUBLIC_BASE_URL": "https://dev.sudo.kevin.moe",
        "SUDO_TRUST_PROXY_AUTH": "1",
    }
    environment = {}
    for line in contents["app.env"].decode().splitlines():
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key in environment:
            raise RecoveryError("application_configuration_invalid")
        environment[key] = value
    flags = {"SUDO_ISO_STORAGE_REQUIRED", "SUDO_APT_STORAGE_REQUIRED"}
    optional = flags | {"SUDO_NETWORK_INTERFACES"}
    if (
        any(environment.get(key) != value for key, value in expected.items())
        or set(environment) - set(expected) - optional
        or any(environment[key] not in {"0", "1"} for key in flags & set(environment))
    ):
        raise RecoveryError("application_configuration_invalid")
    interfaces = environment.get("SUDO_NETWORK_INTERFACES", "")
    if interfaces:
        names = interfaces.split(",")
        if (
            not 1 <= len(names) <= 8
            or len(set(names)) != len(names)
            or any(
                name == "lo" or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", name)
                for name in names
            )
        ):
            raise RecoveryError("application_configuration_invalid")
    iso = tomllib.loads(contents["iso.toml"].decode())
    paths = {
        "staging_root": "/srv/mirror/staging",
        "published_root": "/srv/mirror/published",
        "lock_root": "/var/lib/sudo-mirror/iso-locks",
        "public_base_url": "https://dev.sudo.kevin.moe",
        "gpgv_binary": "/usr/bin/gpgv",
        "tunasync_binary": "/usr/local/bin/tunasync",
        "curl_binary": "/usr/bin/curl",
    }
    if any(iso.get(key) != value for key, value in paths.items()):
        raise RecoveryError("iso_configuration_paths_invalid")
    if iso.get("rsync_binary", "/usr/bin/rsync") != "/usr/bin/rsync":
        raise RecoveryError("iso_configuration_paths_invalid")
    if type(iso.get("fixture")) is not bool or (
        profile in {"development", "mirror-development"} and iso["fixture"]
    ):
        raise RecoveryError("iso_fixture_profile_invalid")
    allowed = set(paths) | {
        "rsync_binary",
        "enabled_transfers",
        "fixture",
        "keyrings",
        "min_free_bytes",
        "max_iso_bytes",
        "max_staging_bytes",
        "max_published_bytes",
        "timeout_seconds",
        "lease_seconds",
        "heartbeat_seconds",
        "rollback_retention_seconds",
    }
    if set(iso) - allowed:
        raise RecoveryError("iso_configuration_unsupported")
    # CI may use a disposable signing key, but arbitrary executables and external fixture endpoints are excluded.
    keyrings = iso.get("keyrings")
    if not isinstance(keyrings, dict) or set(keyrings) != {"Ubuntu", "Debian"}:
        raise RecoveryError("iso_keyring_configuration_invalid")
    standard = {
        "Ubuntu": "/usr/share/keyrings/ubuntu-archive-keyring.gpg",
        "Debian": "/usr/share/keyrings/debian-role-keys.pgp",
    }
    if keyrings != standard and (
        profile != "ci-reduced"
        or not iso["fixture"]
        or any(value != "/etc/sudo-mirror/fixture-keyring.gpg" for value in keyrings.values())
    ):
        raise RecoveryError("iso_keyring_configuration_invalid")
    if not isinstance(iso.get("enabled_transfers"), list) or any(
        not isinstance(item, str) for item in iso["enabled_transfers"]
    ):
        raise RecoveryError("iso_transfer_selection_invalid")
    if len(set(iso["enabled_transfers"])) != len(iso["enabled_transfers"]) or any(
        not re.fullmatch(
            r"(?:ubuntu-(?:22\.04|24\.04|26\.04)-(?:server|desktop)|debian-(?:11|12|13)-dvd-1)-amd64",
            item,
        )
        for item in iso["enabled_transfers"]
    ):
        raise RecoveryError("iso_transfer_selection_invalid")
    for key in (
        "min_free_bytes",
        "max_iso_bytes",
        "max_staging_bytes",
        "max_published_bytes",
        "timeout_seconds",
        "lease_seconds",
        "heartbeat_seconds",
        "rollback_retention_seconds",
    ):
        if type(iso.get(key)) is not int or iso[key] < 0:
            raise RecoveryError("iso_configuration_limits_invalid")
    if (
        any(iso[key] == 0 for key in ("max_iso_bytes", "max_staging_bytes", "max_published_bytes"))
        or not 1 <= iso["heartbeat_seconds"] < iso["lease_seconds"] / 2
        or iso["timeout_seconds"] < 10
    ):
        raise RecoveryError("iso_configuration_limits_invalid")
    users = set()
    for line in contents["basic-auth"].decode().splitlines():
        username, separator, digest = line.partition(":")
        if not separator or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", username):
            raise RecoveryError("basic_auth_configuration_invalid")
        bcrypt = re.fullmatch(r"\$2[aby]\$([0-9]{2})\$[./A-Za-z0-9]{53}", digest)
        sha512 = re.fullmatch(
            r"\$6\$(?:rounds=([0-9]{4,7})\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}", digest
        )
        valid = (
            bcrypt is not None
            and 4 <= int(bcrypt[1]) <= 16
            or sha512 is not None
            and 1000 <= int(sha512[1] or "5000") <= 1000000
        )
        if username in users or not valid:
            raise RecoveryError("basic_auth_configuration_invalid")
        users.add(username)
    if not contents["basic-auth"].strip():
        raise RecoveryError("basic_auth_configuration_invalid")
    for name in ("grafana-admin-password", "grafana-secret-key"):
        if name in contents and (
            not 16 <= len(contents[name].strip()) <= 1024 or b"\x00" in contents[name]
        ):
            raise RecoveryError("grafana_credential_invalid")
    if "management-wireguard" in contents:
        try:
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_file(io.StringIO(contents["management-wireguard"].decode()))
            if parser.defaults() or parser.sections() != ["Interface", "Peer"]:
                raise ValueError
            interface, peer = parser["Interface"], parser["Peer"]
            if set(interface) != {"address", "listenport", "privatekey", "mtu"} or set(peer) != {
                "publickey",
                "allowedips",
            }:
                raise ValueError
            if (
                interface["address"] != "10.204.43.1/30"
                or interface["listenport"] != "51843"
                or interface["mtu"] != "1420"
                or peer["allowedips"] != "10.204.43.2/32"
            ):
                raise ValueError
            for value in (interface["privatekey"], peer["publickey"]):
                raw = base64.b64decode(value, validate=True)
                if len(raw) != 32 or raw == bytes(32) or base64.b64encode(raw).decode() != value:
                    raise ValueError
        except (configparser.Error, KeyError, ValueError, UnicodeError):
            raise RecoveryError("management_configuration_invalid") from None
    if "management-ssh" in contents:
        marker = "# Managed SUDO management access\n"
        expected_policy = (
            marker + "Port 22\nPort 2222\n"
            "AllowUsers root@10.204.43.2/32 sudo-dev@10.204.43.2/32 sudo-deploy\n"
            "Match LocalPort 22\n    DenyUsers root sudo-dev\nMatch all\n"
            if profile in {"development", "mirror-development"}
            else marker + "AllowUsers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\n"
        )
        if contents["management-ssh"] != expected_policy.encode():
            raise RecoveryError("management_ssh_policy_invalid")


def create_archive(
    output: Path, contents: dict[str, bytes], profile: str, commit: str, counts: dict
) -> dict:
    validate_inventory(set(contents))
    validate_configuration(contents, profile)
    manifest = {
        "format": 1,
        "profile": profile,
        "commit": commit,
        "schema_version": SCHEMA_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "counts": counts,
        "scope": "application_state_and_credentials_without_cached_or_published_content",
        "files": {
            name: {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
            for name, content in sorted(contents.items())
        },
    }
    encoded = json.dumps(manifest, sort_keys=True).encode()
    with tarfile.open(output, "w", format=tarfile.USTAR_FORMAT) as archive:
        for name, content in [("manifest.json", encoded), *sorted(contents.items())]:
            limit = DATABASE_LIMIT if name == "state.sqlite3" else CONFIG_LIMIT
            if len(content) > limit:
                raise RecoveryError("archive_member_limit_exceeded")
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(content), 0o600
            archive.addfile(info, io.BytesIO(content))
    if output.stat().st_size > ARCHIVE_LIMIT:
        raise RecoveryError("archive_size_limit_exceeded")
    return manifest


def validate_archive(
    archive_path: Path, profile: str, commit: str
) -> tuple[dict, dict[str, bytes]]:
    check_path(archive_path)
    if archive_path.stat().st_size > ARCHIVE_LIMIT:
        raise RecoveryError("archive_size_limit_exceeded")
    contents = {}
    with tarfile.open(archive_path, "r:") as archive:
        for member in archive:
            if (
                len(contents) > len(ENTRIES)
                or member.name not in set(ENTRIES) | {"manifest.json"}
                or member.name in contents
                or not member.isreg()
                or member.issparse()
                or member.pax_headers
            ):
                raise RecoveryError("unsafe_archive_member")
            limit = DATABASE_LIMIT if member.name == "state.sqlite3" else CONFIG_LIMIT
            if not 0 <= member.size <= limit:
                raise RecoveryError("archive_member_limit_exceeded")
            stream = archive.extractfile(member)
            if stream is None:
                raise RecoveryError("missing_archive_member")
            with stream:
                contents[member.name] = stream.read(limit + 1)
            if len(contents[member.name]) != member.size:
                raise RecoveryError("archive_member_truncated")
    manifest = checked_json(contents.pop("manifest.json", b""))
    validate_inventory(set(contents))
    if (
        not isinstance(manifest, dict)
        or type(manifest.get("format")) is not int
        or manifest["format"] != 1
        or manifest.get("profile") != profile
        or manifest.get("commit") != commit
        or manifest.get("schema_version") != SCHEMA_VERSION
        or not isinstance(manifest.get("files"), dict)
        or set(manifest["files"]) != set(contents)
    ):
        raise RecoveryError("bundle_identity_mismatch")
    for name, content in contents.items():
        if manifest["files"][name] != {
            "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        }:
            raise RecoveryError("bundle_content_hash_mismatch")
    validate_configuration(contents, profile)
    return manifest, contents


def age_transform(
    source: Path, destination: Path, *, recipient=None, identity=None, binary="/usr/bin/age"
) -> None:
    if (recipient is None) == (identity is None):
        raise RecoveryError("exactly_one_age_operation_required")
    if recipient is not None and not re.fullmatch(r"age1[0-9a-z]{58}", recipient):
        raise RecoveryError("native_age_recipient_required")
    arguments = (
        [binary, "--encrypt", "--recipient", recipient]
        if recipient
        else [binary, "--decrypt", "--identity", str(identity)]
    )
    # stdin/stdout avoid shell expansion and plaintext arguments; age diagnostics remain private.
    try:
        with source.open("rb") as input_stream, destination.open("xb") as output_stream:
            result = subprocess.run(
                arguments,
                stdin=input_stream,
                stdout=output_stream,
                stderr=subprocess.DEVNULL,
                timeout=60,
                check=False,
            )
            output_stream.flush()
            os.fsync(output_stream.fileno())
        if result.returncode:
            raise RecoveryError("age_operation_failed")
        if destination.stat().st_size > ARCHIVE_LIMIT + 1024**2:
            raise RecoveryError("age_output_size_limit_exceeded")
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def validate_identity(path: Path) -> None:
    content = read_regular(path, CONFIG_LIMIT, private=True).decode()
    keys = [line for line in content.splitlines() if line and not line.startswith("#")]
    if len(keys) != 1 or not re.fullmatch(r"AGE-SECRET-KEY-1[0-9A-Z]{58}", keys[0]):
        raise RecoveryError("native_private_age_identity_required")


def normalize_restored_database(path: Path) -> dict:
    counts = validate_database(path)
    with closing(sqlite3.connect(path)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        with connection:
            connection.execute("UPDATE packages SET health='unknown',last_check=NULL")
            connection.execute(
                "UPDATE releases SET state='unknown',warning_code='recovery_revalidation_required',"
                "last_check=NULL,last_successful_check=NULL,consecutive_check_failures=0,discovery_token=NULL,"
                "published_fingerprint=NULL,published_at=NULL,verified_at=NULL,bytes=NULL,"
                "download_url=NULL,checksum_url=NULL,signature_url=NULL"
            )
            connection.execute(
                "UPDATE iso_publications SET state='abandoned' WHERE state IN ('prepared','committed')"
            )
            connection.execute(
                "UPDATE jobs SET state='superseded',last_error='recovery_content_not_backed_up' WHERE state='succeeded'"
            )
            connection.execute("UPDATE jobs SET lease_expires_at=0 WHERE state='running'")
            connection.execute("DELETE FROM runtime_snapshots")
            # Observations belong to the old host; alert/event history is separate.
            connection.execute("DELETE FROM monitor_observations")
            # Durable daily facts survive. Open seconds cannot safely be joined
            # with logs on another host, so their peak loses completeness.
            connection.execute(
                "UPDATE metric_daily SET peak_complete=0 WHERE day IN "
                "(SELECT date(second,'unixepoch') FROM metric_peak_buckets)"
            )
            connection.execute("DELETE FROM metric_cursors")
            connection.execute("DELETE FROM metric_peak_buckets")
            connection.execute("DELETE FROM metric_rollup_state")
            connection.execute("INSERT INTO metric_rollup_state(id,recovery_pending) VALUES(1,1)")
            # Sampled throughput history is durable, but counters and monotonic
            # timestamps belong to the old host and cannot seed a new rate.
            connection.execute("DELETE FROM network_baseline")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    validate_database(path)
    return counts


def owner(entry: Entry) -> tuple[int, int]:
    import grp
    import pwd

    return pwd.getpwnam(entry.user).pw_uid, grp.getgrnam(entry.group).gr_gid


def verify_entry(path: Path, entry: Entry) -> None:
    check_path(path)
    metadata = path.stat()
    uid, gid = owner(entry)
    if (
        metadata.st_uid != uid
        or metadata.st_gid != gid
        or stat.S_IMODE(metadata.st_mode) != entry.mode
    ):
        raise RecoveryError("managed_file_permissions_invalid")


def install_guards(states: dict[str, bool]) -> None:
    for unit in states:
        directory = Path("/etc/systemd/system") / (unit + ".d")
        if directory.is_symlink():
            raise RecoveryError("unsafe_unit_dropin")
        directory.mkdir(mode=0o755, exist_ok=True)
        path = directory / "50-recovery-guard.conf"
        if path.exists() and read_regular(path, CONFIG_LIMIT) != GUARD.encode():
            raise RecoveryError("unmanaged_unit_guard")
        atomic_write(path, GUARD.encode(), mode=0o644)
    command(["systemctl", "daemon-reload"])


def cleanup_pending(pending: Path) -> None:
    # Only this operation's bounded, direct, root-private files can be discarded.
    private_directory(pending)
    children = list(pending.iterdir())
    for path in children:
        if path.name not in set(ENTRIES) | {"journal.json"} and not re.fullmatch(
            r"\.recovery-[a-z0-9_]{8}", path.name
        ):
            raise RecoveryError("unexpected_recovery_residue")
        read_regular(path, DATABASE_LIMIT, private=True)
    for path in children:
        path.unlink()
    pending.rmdir()
    sync_directory(BASE)


def rollback_pending() -> bool:
    pending = BASE / "pending"
    if not pending.exists():
        if (BASE / "incomplete").exists():
            raise RecoveryError("recovery_guard_without_journal")
        return False
    private_directory(pending)
    if not (pending / "journal.json").exists() and not (BASE / "incomplete").exists():
        # A crash before the first journal or after committed cleanup never leaves
        # a destination mutation without the marker. Discard only known residue.
        cleanup_pending(pending)
        return False
    journal = checked_json(read_regular(pending / "journal.json", CONFIG_LIMIT, private=True))
    if (
        not isinstance(journal, dict)
        or journal.get("format") != 1
        or journal.get("phase") not in {"prepared", "committed", "rolled_back"}
    ):
        raise RecoveryError("recovery_journal_invalid")
    rolled_back = journal["phase"] == "prepared"
    if rolled_back:
        records = journal.get("before")
        if not isinstance(records, dict) or set(records) - set(ENTRIES):
            raise RecoveryError("recovery_journal_invalid")
        # Validate every rollback source before changing any destination.
        before = {}
        for name, record in records.items():
            if record is None:
                before[name] = None
            elif (
                isinstance(record, dict)
                and set(record) == {"sha256", "mode", "uid", "gid"}
                and all(
                    type(record[key]) is int and record[key] >= 0 for key in ("mode", "uid", "gid")
                )
            ):
                content = read_regular(pending / name, CONFIG_LIMIT, private=True)
                if hashlib.sha256(content).hexdigest() != record["sha256"]:
                    raise RecoveryError("rollback_hash_invalid")
                before[name] = content
            else:
                raise RecoveryError("recovery_journal_invalid")
        for name, content in reversed(list(before.items())):
            path = Path(ENTRIES[name].path)
            check_path(path, leaf_exists=False)
            if content is None:
                path.unlink(missing_ok=True)
                sync_directory(path.parent)
            else:
                record = records[name]
                atomic_write(path, content, record["mode"], record["uid"], record["gid"])
        # A later cleanup crash must not try to read already removed rollback
        # files. Record this durable terminal state before releasing the guard.
        journal["phase"] = "rolled_back"
        atomic_write(pending / "journal.json", json.dumps(journal, sort_keys=True).encode())
    (BASE / "incomplete").unlink(missing_ok=True)
    sync_directory(BASE)
    cleanup_pending(pending)
    return rolled_back


def install_transaction(contents: dict[str, bytes]) -> None:
    sidecars = [Path(str(DATABASE) + suffix) for suffix in ("-wal", "-shm")]
    if (
        DATABASE.exists()
        or DATABASE.is_symlink()
        or any(path.exists() or path.is_symlink() for path in sidecars)
    ):
        raise RecoveryError("destination_database_not_empty")
    pending = BASE / "pending"
    pending.mkdir(mode=0o700)
    journal = {"format": 1, "phase": "prepared", "before": {}}
    try:
        for name in contents:
            entry = ENTRIES[name]
            path = Path(entry.path)
            check_path(path, leaf_exists=False)
            owner(entry)
            if path.exists():
                content = read_regular(path, CONFIG_LIMIT)
                metadata = path.stat()
                atomic_write(pending / name, content)
                journal["before"][name] = {
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "mode": stat.S_IMODE(metadata.st_mode),
                    "uid": metadata.st_uid,
                    "gid": metadata.st_gid,
                }
            else:
                journal["before"][name] = None
        atomic_write(pending / "journal.json", json.dumps(journal, sort_keys=True).encode())
        atomic_write(BASE / "incomplete", b"restore_incomplete\n")
        # Database is installed last, after every configuration is durable.
        for name in [item for item in contents if item != "state.sqlite3"] + ["state.sqlite3"]:
            entry = ENTRIES[name]
            uid, gid = owner(entry)
            atomic_write(Path(entry.path), contents[name], entry.mode, uid, gid)
        journal["phase"] = "committed"
        atomic_write(pending / "journal.json", json.dumps(journal, sort_keys=True).encode())
    except BaseException:
        if (BASE / "incomplete").exists():
            rollback_pending()
        else:
            cleanup_pending(pending)
        raise
    rollback_pending()


def export_bundle(arguments) -> dict:
    verify_host(arguments.profile, arguments.commit)
    check_path(arguments.output, leaf_exists=False)
    if arguments.output.exists():
        raise RecoveryError("output_already_exists")
    with operation_lock():
        if (BASE / "pending").exists() or (BASE / "incomplete").exists():
            raise RecoveryError("interrupted_restore_requires_rollback")
        states = unit_states()
        try:
            stop_units(states)
            with tempfile.TemporaryDirectory(prefix="export-", dir=BASE) as folder:
                temporary = Path(folder)
                verify_entry(DATABASE, ENTRIES["state.sqlite3"])
                counts = snapshot_database(DATABASE, temporary / "state.sqlite3")
                contents = {
                    "state.sqlite3": read_regular(temporary / "state.sqlite3", DATABASE_LIMIT)
                }
                for name, entry in ENTRIES.items():
                    if name == "state.sqlite3":
                        continue
                    path = Path(entry.path)
                    if entry.required or path.exists() or path.is_symlink():
                        verify_entry(path, entry)
                        contents[name] = read_regular(path, CONFIG_LIMIT)
                create_archive(
                    temporary / "bundle.tar", contents, arguments.profile, arguments.commit, counts
                )
                age_transform(
                    temporary / "bundle.tar",
                    temporary / "bundle.age",
                    recipient=arguments.recipient,
                )
                encrypted = read_regular(temporary / "bundle.age", ARCHIVE_LIMIT + 1024**2)
                atomic_write(arguments.output, encrypted)
        finally:
            resume_units(states)
    return {
        "operation": "export",
        "result": "ok",
        "profile": arguments.profile,
        "commit": arguments.commit,
        "schema_version": SCHEMA_VERSION,
        "counts": counts,
        "sha256": hashlib.sha256(encrypted).hexdigest(),
    }


def restore_bundle(arguments) -> dict:
    verify_host(arguments.profile, arguments.expected_commit)
    if not arguments.confirm_empty_state:
        raise RecoveryError("empty_state_confirmation_required")
    if not re.fullmatch(r"[0-9a-f]{64}", arguments.expected_sha256):
        raise RecoveryError("trusted_ciphertext_digest_required")
    encrypted = read_regular(arguments.bundle, ARCHIVE_LIMIT + 1024**2)
    if hashlib.sha256(encrypted).hexdigest() != arguments.expected_sha256:
        raise RecoveryError("ciphertext_digest_mismatch")
    validate_identity(arguments.identity)
    with operation_lock():
        states = unit_states(RESTORE_UNITS)
        stop_units(states)
        install_guards(states)
        rollback_pending()
        if DATABASE.exists() or DATABASE.is_symlink():
            raise RecoveryError("destination_database_not_empty")
        with tempfile.TemporaryDirectory(prefix="restore-", dir=BASE) as folder:
            temporary = Path(folder)
            atomic_write(temporary / "bundle.age", encrypted)
            age_transform(
                temporary / "bundle.age", temporary / "bundle.tar", identity=arguments.identity
            )
            _, contents = validate_archive(
                temporary / "bundle.tar", arguments.profile, arguments.expected_commit
            )
            atomic_write(temporary / "state.sqlite3", contents["state.sqlite3"])
            counts = normalize_restored_database(temporary / "state.sqlite3")
            contents["state.sqlite3"] = read_regular(temporary / "state.sqlite3", DATABASE_LIMIT)
            # An explicit activation step must follow reconciliation on this new host.
            Path("/etc/sudo-mirror/runtime-enabled").unlink(missing_ok=True)
            install_transaction(contents)
    return {
        "operation": "restore",
        "result": "ok",
        "profile": arguments.profile,
        "commit": arguments.expected_commit,
        "schema_version": SCHEMA_VERSION,
        "counts": counts,
        "services": "stopped",
        "content": "requires_revalidation_and_download",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export")
    export.add_argument("--profile", required=True, choices=PROFILES)
    export.add_argument("--commit", required=True)
    export.add_argument("--recipient", required=True)
    export.add_argument("--output", required=True, type=Path)
    restore = commands.add_parser("restore")
    restore.add_argument("--profile", required=True, choices=PROFILES)
    restore.add_argument("--expected-commit", required=True)
    restore.add_argument("--expected-sha256", required=True)
    restore.add_argument("--identity", required=True, type=Path)
    restore.add_argument("--bundle", required=True, type=Path)
    restore.add_argument("--confirm-empty-state", action="store_true")
    rollback = commands.add_parser("rollback-interrupted")
    rollback.add_argument("--profile", required=True, choices=PROFILES)
    rollback.add_argument("--commit", required=True)
    arguments = parser.parse_args()
    os.umask(0o077)
    try:
        if arguments.command == "export":
            result = export_bundle(arguments)
        elif arguments.command == "restore":
            result = restore_bundle(arguments)
        else:
            verify_host(arguments.profile, arguments.commit)
            with operation_lock():
                stop_units(unit_states(RESTORE_UNITS))
                result = {
                    "operation": "rollback",
                    "result": "ok",
                    "rolled_back": rollback_pending(),
                    "services": "stopped",
                }
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as error:
        reason = (
            str(error)
            if isinstance(error, RecoveryError) and re.fullmatch(r"[a-z_]+", str(error))
            else "recovery_operation_failed"
        )
        print(json.dumps({"operation": arguments.command, "result": "failed", "reason": reason}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
