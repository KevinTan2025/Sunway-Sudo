"""Stage the fixed production application while its public maintenance gate is active."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

import deploy_release
import runtime_profile

ROOT = Path("/")
SOURCE = Path(__file__).resolve().parent
STATE = Path("/var/lib/sudo-production-platform")
ROOT_UID = 0
WRITERS = deploy_release.WRITER_NAMES
INACTIVE_UNITS = (
    "sudo-apt-maintenance.timer",
    "sudo-apt-maintenance.service",
    "apt-cacher-ng.service",
    "prometheus.service",
    "prometheus-node-exporter.service",
    "grafana-server.service",
)


class PlatformError(RuntimeError):
    pass


def path(name: str) -> Path:
    return ROOT / name.lstrip("/")


def run(arguments: list[str]) -> str:
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=45)
    if result.returncode:
        raise PlatformError("command_failed:" + arguments[0])
    return result.stdout.strip()


def trusted_directory(folder: Path, *, lock_parent: bool = False) -> None:
    for parent in reversed((folder, *folder.parents)):
        value = parent.lstat()
        shared_lock_parent = (
            lock_parent
            and parent == folder == path("/run/lock")
            and stat.S_IMODE(value.st_mode) == 0o1777
        )
        if (
            not stat.S_ISDIR(value.st_mode)
            or value.st_uid != ROOT_UID
            or value.st_mode & 0o022
            and not shared_lock_parent
        ):
            raise PlatformError("unsafe_configuration_directory")


def read_config(filename: Path) -> bytes:
    trusted_directory(filename.parent)
    metadata = filename.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != ROOT_UID
        or metadata.st_nlink != 1
        or metadata.st_mode & 0o022
        or metadata.st_size > 1024 * 1024
    ):
        raise PlatformError("unsafe_configuration_file")
    with os.fdopen(os.open(filename, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise PlatformError("configuration_changed")
        return stream.read(1024 * 1024 + 1)


def write(filename: Path, content: bytes, mode: int, gid: int = 0) -> None:
    trusted_directory(filename.parent)
    if filename.exists() or filename.is_symlink():
        read_config(filename)
    deploy_release.atomic_write(filename, content, mode=mode, uid=ROOT_UID, gid=gid)


def identities(value: dict) -> tuple[bytes, bytes]:
    if not isinstance(value, dict) or set(value) != {"deployment_public_key", "operator_htpasswd"}:
        raise PlatformError("invalid_production_identities")
    public = value["deployment_public_key"]
    password = value["operator_htpasswd"]
    if not isinstance(public, str) or not re.fullmatch(
        r"ssh-ed25519 [A-Za-z0-9+/]{68} SUDO-production-release", public
    ):
        raise PlatformError("invalid_production_deployment_key")
    import base64

    blob = base64.b64decode(public.split()[1], validate=True)
    if (
        len(blob) != 51
        or blob[:19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
        or blob[19:] == bytes(32)
    ):
        raise PlatformError("invalid_ed25519_encoding")
    if not isinstance(password, str) or not re.fullmatch(
        r"kevin:\$2[by]\$12\$[./A-Za-z0-9]{53}", password
    ):
        raise PlatformError("invalid_operator_password_hash")
    authorization = (
        'restrict,command="/usr/local/sbin/sudo-production-deploy-entry" ' + public + "\n"
    )
    return authorization.encode(), (password + "\n").encode()


def previous_environment(content: bytes) -> dict:
    values = {}
    for line in content.decode().splitlines():
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition("=")
        if not separator or not name or name in values:
            raise PlatformError("unrecognized_existing_environment")
        values[name] = value
    expected = {
        "development": "https://dev.sudo.kevin.moe",
        "production": "https://sudo.kevin.moe",
    }
    role = values.get("SUDO_ENVIRONMENT")
    if (
        role not in expected
        or values.get("SUDO_PUBLIC_BASE_URL") != expected[role]
        or values.get("SUDO_DB_PATH") != "/var/lib/sudo-mirror/state.sqlite3"
        or values.get("SUDO_STATE_DIR") != "/var/lib/sudo-mirror"
    ):
        raise PlatformError("unrecognized_existing_environment")
    return values


def maintenance_gate() -> None:
    site = path("/etc/nginx/sites-available/sudo-production")
    if read_config(site) != read_config(SOURCE / "nginx-production-maintenance.conf"):
        raise PlatformError("maintenance_gate_required")
    link = path("/etc/nginx/sites-enabled/sudo-production")
    trusted_directory(link.parent)
    metadata = link.lstat()
    if (
        not stat.S_ISLNK(metadata.st_mode)
        or metadata.st_uid != ROOT_UID
        or os.readlink(link) != str(site)
    ):
        raise PlatformError("maintenance_gate_link_required")
    run(["nginx", "-t"])
    run(["systemctl", "is-active", "--quiet", "nginx.service"])


def require_inactive_runtime() -> None:
    for unit in INACTIVE_UNITS:
        if run(["systemctl", "show", unit, "--property=ActiveState", "--value"]) != "inactive":
            raise PlatformError("active_runtime_requires_separate_migration")


def prepare_access_log(web_uid: int, adm_gid: int) -> None:
    directory = path("/var/log/sudo-production")
    trusted_directory(directory.parent)
    if not directory.exists() and not directory.is_symlink():
        directory.mkdir(mode=0o750)
        os.chown(directory, ROOT_UID, adm_gid)
        directory.chmod(0o750)
    metadata = directory.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != ROOT_UID
        or metadata.st_gid != adm_gid
        or stat.S_IMODE(metadata.st_mode) != 0o750
    ):
        raise PlatformError("unsafe_production_log_directory")
    target = directory / "access.log"
    if not target.exists() and not target.is_symlink():
        descriptor = os.open(
            target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640
        )
        with os.fdopen(descriptor, "wb") as stream:
            os.fchown(stream.fileno(), ROOT_UID, adm_gid)
            os.fchmod(stream.fileno(), 0o640)
    metadata = target.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid not in (ROOT_UID, web_uid)
        or metadata.st_gid != adm_gid
        or stat.S_IMODE(metadata.st_mode) != 0o640
        or metadata.st_nlink != 1
    ):
        raise PlatformError("unsafe_production_access_log")
    # USR1 changes a root-created log's owner to the worker user. Give that user
    # only directory traversal, preserving the log contents and group boundary.
    run(["setfacl", "--no-mask", "-m", "u:www-data:--x", str(directory)])


def environment() -> bytes:
    return (
        "SUDO_ENVIRONMENT=production\n"
        "SUDO_STATE_DIR=/var/lib/sudo-mirror\n"
        "SUDO_DB_PATH=/var/lib/sudo-mirror/state.sqlite3\n"
        "SUDO_PUBLIC_BASE_URL=https://sudo.kevin.moe\n"
        "SUDO_TRUST_PROXY_AUTH=1\n"
        "SUDO_ISO_STORAGE_REQUIRED=1\n"
        "SUDO_APT_STORAGE_REQUIRED=1\n"
        "SUDO_NETWORK_INTERFACES=eth0\n"
    ).encode()


def monitor_unit(source: bytes) -> bytes:
    replacements = {
        b"--disk-min-free-bytes 1073741824": b"--disk-min-free-bytes 53687091200",
        b"--system-disk-min-free-bytes 2147483648": b"--system-disk-min-free-bytes 5368709120",
        b"--apt-disk-min-free-bytes 134217728": b"--apt-disk-min-free-bytes 21474836480",
    }
    for old, new in replacements.items():
        if source.count(old) != 1:
            raise PlatformError("unexpected_monitor_template")
        source = source.replace(old, new)
    return source


def installation_files(credentials: dict, app_gid: int, web_gid: int, apt_gid: int) -> dict:
    authorization, password = identities(credentials)
    mapping = {
        "/usr/local/sbin/sudo-deploy-production-release": ("deploy_release.py", 0o755, 0),
        "/usr/local/sbin/runtime_profile.py": ("runtime_profile.py", 0o644, 0),
        "/usr/local/sbin/sudo-production-deploy-entry": ("production_deploy_entry.sh", 0o755, 0),
        "/etc/systemd/system/sudo-api.service": ("sudo-api.service", 0o644, 0),
        "/etc/systemd/system/sudo-monitor.service": ("sudo-monitor.service", 0o644, 0),
        "/etc/systemd/system/sudo-monitor.timer": ("sudo-monitor.timer", 0o644, 0),
        "/etc/systemd/system/apt-cacher-ng.service": ("apt-cache.service", 0o644, 0),
        "/etc/systemd/system/sudo-apt-maintenance.timer": ("apt-maintenance.timer", 0o644, 0),
        "/etc/sudo-apt/acng.conf": ("apt-acng.conf", 0o640, apt_gid),
        "/etc/logrotate.d/sudo-apt": ("apt-logrotate.conf", 0o644, 0),
        "/etc/logrotate.d/sudo-downloads": ("download-logrotate.conf", 0o644, 0),
        "/etc/logrotate.d/sudo-production": ("production-web-logrotate.conf", 0o644, 0),
        "/etc/nginx/conf.d/sudo-apt.conf": ("apt-nginx-http.conf", 0o644, 0),
        "/etc/nginx/snippets/sudo-apt-proxy.conf": ("apt-nginx-proxy.conf", 0o644, 0),
        "/etc/nginx/sudo-routes/apt.conf": ("apt-nginx-server.conf", 0o644, 0),
        "/etc/nginx/sudo-routes/iso.conf": ("iso-nginx.conf", 0o644, 0),
        "/etc/systemd/system/prometheus.service": ("observability-prometheus.service", 0o644, 0),
        "/etc/systemd/system/prometheus-node-exporter.service": (
            "observability-node-exporter.service",
            0o644,
            0,
        ),
        "/etc/systemd/system/grafana-server.service": ("observability-grafana.service", 0o644, 0),
        "/etc/sudo-observability/prometheus.yml": ("observability-prometheus.yml", 0o644, 0),
        "/etc/sudo-observability/grafana.ini": ("observability-grafana.ini", 0o644, 0),
        "/etc/sudo-observability/provisioning/datasources/sudo.yml": (
            "observability-datasources.yml",
            0o644,
            0,
        ),
        "/etc/sudo-observability/provisioning/dashboards/sudo.yml": (
            "observability-dashboards.yml",
            0o644,
            0,
        ),
        "/etc/sudo-observability/dashboards/node.json": ("observability-dashboard.json", 0o644, 0),
        "/etc/sudo-mirror/iso.toml": ("iso-production.toml", 0o640, app_gid),
    }
    files = {
        name: (read_config(SOURCE / item), mode, gid) for name, (item, mode, gid) in mapping.items()
    }
    files["/etc/systemd/system/sudo-monitor.service"] = (
        monitor_unit(files["/etc/systemd/system/sudo-monitor.service"][0]),
        0o644,
        0,
    )
    files.update(
        {
            "/etc/sudo-mirror/app.env": (environment(), 0o640, app_gid),
            "/etc/nginx/sudo-production.htpasswd": (password, 0o640, web_gid),
            "/home/sudo-deploy/.ssh/authorized_keys": (authorization, 0o644, 0),
            "/etc/sudoers.d/sudo-deploy": (
                b"sudo-deploy ALL=(root) NOPASSWD: /usr/local/sbin/sudo-deploy-production-release *\n",
                0o440,
                0,
            ),
        }
    )
    return files


@contextmanager
def lock(filename: Path):
    import fcntl

    trusted_directory(filename.parent, lock_parent=True)
    descriptor = os.open(filename, os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "a") as stream:
        metadata = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != ROOT_UID
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o077
        ):
            raise PlatformError("unsafe_platform_lock")
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def restore_files(saved: dict, backup: Path) -> None:
    for name, item in reversed(list(saved.items())):
        target = path(name)
        if item is None:
            if target.exists() or target.is_symlink():
                read_config(target)
                target.unlink()
        else:
            data = read_config(backup / item["backup"])
            if hashlib.sha256(data).hexdigest() != item["sha256"]:
                raise PlatformError("backup_integrity_failed")
            write(target, data, item["mode"], item["gid"])


def configure(commit: str, credentials: dict) -> dict:
    import grp
    import pwd

    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise PlatformError("full_commit_required")
    runtime_profile.validate_install_target("production")
    maintenance_gate()
    files = installation_files(
        credentials,
        grp.getgrnam("sudo-app").gr_gid,
        grp.getgrnam("www-data").gr_gid,
        grp.getgrnam("apt-cacher-ng").gr_gid,
    )
    # Refuse role drift before stopping anything; no arbitrary environment values are adopted.
    previous_environment(read_config(path("/etc/sudo-mirror/app.env")))
    require_inactive_runtime()
    rotate = path("/etc/logrotate.d/sudo-production")
    if (rotate.exists() or rotate.is_symlink()) and read_config(rotate) != files[
        "/etc/logrotate.d/sudo-production"
    ][0]:
        raise PlatformError("unmanaged_production_logrotate")
    root_info = os.statvfs(ROOT)
    if root_info.f_bavail * root_info.f_frsize < 5 * 1024**3:
        raise PlatformError("system_reserve_required")
    trusted_directory(STATE.parent)
    if not STATE.exists():
        STATE.mkdir(mode=0o700)
    trusted_directory(STATE)
    with ExitStack() as locks:
        for filename in (
            path("/var/lib/sudo-deploy/deploy.lock"),
            path("/run/lock/sudo-production-platform.lock"),
            path("/run/lock/sudo-mirror-runtime.lock"),
        ):
            locks.enter_context(lock(filename))
        maintenance_gate()
        require_inactive_runtime()
        prepare_access_log(pwd.getpwnam("www-data").pw_uid, grp.getgrnam("adm").gr_gid)
        backup = STATE / (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + commit[:12])
        backup.mkdir(mode=0o700)
        saved = {}
        for number, name in enumerate(files):
            target = path(name)
            trusted_directory(target.parent)
            if target.exists() or target.is_symlink():
                content = read_config(target)
                metadata = target.lstat()
                filename = f"file-{number:03}"
                write(backup / filename, content, 0o600)
                saved[name] = {
                    "backup": filename,
                    "mode": stat.S_IMODE(metadata.st_mode),
                    "gid": metadata.st_gid,
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
            else:
                saved[name] = None
        journal = {
            "profile": "production",
            "source_commit": commit,
            "files": saved,
            "state": "prepared",
        }
        write(backup / "journal.json", json.dumps(journal).encode(), 0o600)
        candidate = backup / "sudoers.candidate"
        write(candidate, files["/etc/sudoers.d/sudo-deploy"][0], 0o440)
        run(["visudo", "-cf", str(candidate)])
        previous_states = deploy_release.writer_units()
        api_state = run(
            ["systemctl", "show", "sudo-api.service", "--property=ActiveState", "--value"]
        )
        if api_state not in ("active", "inactive"):
            raise PlatformError("unstable_api_state")
        api_active = api_state == "active"
        changed = False
        try:
            deploy_release.stop_writers(previous_states)
            database = path("/var/lib/sudo-mirror/state.sqlite3")
            if database.exists() or database.is_symlink():
                metadata = database.lstat()
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                    raise PlatformError("unsafe_application_database")
                deploy_release.backup_database(database, backup / "state.sqlite3.backup")
            for name, (content, mode, gid) in files.items():
                changed = True
                write(path(name), content, mode, gid)
            run(["systemctl", "daemon-reload"])
            run(["visudo", "-c"])
            run(["nginx", "-t"])
            run(
                [
                    "/usr/bin/promtool",
                    "check",
                    "config",
                    str(path("/etc/sudo-observability/prometheus.yml")),
                ]
            )
            run(["systemctl", "reload", "nginx.service"])
            journal["state"] = "configured"
            write(backup / "journal.json", json.dumps(journal).encode(), 0o600)
        except BaseException:
            if changed:
                restore_files(saved, backup)
                run(["systemctl", "daemon-reload"])
                run(["nginx", "-t"])
                run(["systemctl", "reload", "nginx.service"])
            if api_active:
                run(["systemctl", "start", "sudo-api.service"])
            deploy_release.restore_writers(previous_states)
            journal["state"] = "rolled_back"
            write(backup / "journal.json", json.dumps(journal).encode(), 0o600)
            raise
        return {
            "configured": True,
            "profile": "production",
            "source_commit": commit,
            "backup": str(backup),
            "application_stopped": True,
            "public_stage": "maintenance",
            "configuration_files": len(files),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configure", choices=("configure",))
    parser.add_argument("--commit", required=True)
    arguments = parser.parse_args()
    try:
        import sys

        raw = sys.stdin.read(2049)
        if len(raw) > 2048:
            raise PlatformError("identity_input_too_large")
        result = configure(arguments.commit, runtime_profile.unique_json(raw))
        print(json.dumps(result))
        return 0
    except Exception as error:  # noqa: BLE001 - credentials and configuration never reach diagnostics.
        print(
            json.dumps(
                {
                    "configured": False,
                    "reason": str(error)
                    if isinstance(error, PlatformError)
                    else "production_platform_failed",
                }
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
