"""Prepare the fixed PROD HTTP endpoint, then enable its maintenance-only TLS site.

Run prepare-http before certbot certonly --webroot -w /var/lib/sudo-production/acme
-d sudo.kevin.moe --cert-name sudo.kevin.moe. Run enable-tls after issuance.
This helper does not install packages or change application, firewall or storage settings.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import runtime_profile


ROOT = Path("/")
ROOT_UID = 0
ROOT_GID = 0
DOMAIN = "sudo.kevin.moe"
MARKER = b"SUDO production web foundation v1\n"
TEMPLATE = Path(__file__).with_name("nginx-production-maintenance.conf")


class WebError(RuntimeError):
    pass


def run(arguments: list[str]) -> str:
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=30, check=False)
    if result.returncode:
        # Never echo certificate/key material or environment-dependent command output.
        raise WebError("command_failed:" + arguments[0])
    return result.stdout.strip()


def metadata(path: Path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def directory(path: Path) -> None:
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != ROOT_UID
        or info.st_gid != ROOT_GID
        or info.st_mode & 0o022
    ):
        raise WebError("unsafe_directory:" + str(path))


def ancestors(path: Path) -> None:
    for parent in reversed((path, *path.parents)):
        directory(parent)


def read_file(path: Path, *, private: bool = False) -> bytes:
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != ROOT_UID
        or info.st_gid != ROOT_GID
        or info.st_nlink != 1
        or info.st_mode & (0o077 if private else 0o022)
        or info.st_size > 65536
    ):
        raise WebError("unsafe_file:" + str(path))
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise WebError("file_changed:" + str(path))
        content = stream.read(65537)
    if len(content) > 65536:
        raise WebError("file_too_large:" + str(path))
    return content


def configurations() -> tuple[bytes, bytes]:
    full = TEMPLATE.read_text(encoding="utf-8")
    start = "# BEGIN TLS\n"
    end = "# END TLS\n"
    if full.count(start) != 1 or full.count(end) != 1 or not full.endswith(end):
        raise WebError("invalid_template")
    return full.split(start)[0].encode(), full.encode()


def certificate() -> None:
    live = ROOT / "etc/letsencrypt/live" / DOMAIN
    archive = ROOT / "etc/letsencrypt/archive" / DOMAIN
    ancestors(live)
    ancestors(archive)
    for name in ("fullchain", "privkey"):
        path = live / (name + ".pem")
        info = path.lstat()
        if not stat.S_ISLNK(info.st_mode) or info.st_uid != ROOT_UID or info.st_gid != ROOT_GID:
            raise WebError("certificate_link_invalid")
        target = path.resolve(strict=True)
        if target.parent != archive or not re.fullmatch(name + r"[1-9][0-9]*\.pem", target.name):
            raise WebError("certificate_target_invalid")
        read_file(target, private=name == "privkey")
    fullchain = str(live / "fullchain.pem")
    key = str(live / "privkey.pem")
    run(
        [
            "openssl",
            "verify",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            DOMAIN,
            "-CAfile",
            str(ROOT / "etc/ssl/certs/ca-certificates.crt"),
            "-untrusted",
            fullchain,
            fullchain,
        ]
    )
    if run(["openssl", "x509", "-in", fullchain, "-pubkey", "-noout"]) != run(
        ["openssl", "pkey", "-in", key, "-pubout"]
    ):
        raise WebError("certificate_key_mismatch")


def atomic_write(path: Path, content: bytes, mode: int = 0o644) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=".sudo-production-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            os.fchown(stream.fileno(), ROOT_UID, ROOT_GID)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def make_directory(path: Path) -> None:
    path.mkdir(mode=0o755)
    os.chown(path, ROOT_UID, ROOT_GID)
    path.chmod(0o755)


@contextmanager
def exclusive(directory_path: Path):
    import fcntl

    descriptor = os.open(directory_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


def inspect_site(
    site: Path, link: Path, versions: tuple[bytes, bytes]
) -> tuple[bytes | None, bool]:
    previous = read_file(site) if metadata(site) is not None else None
    if previous is not None and previous not in versions:
        raise WebError("unmanaged_production_site")
    linked = metadata(link)
    if linked is not None and (
        not stat.S_ISLNK(linked.st_mode)
        or linked.st_uid != ROOT_UID
        or linked.st_gid != ROOT_GID
        or os.readlink(link) != str(site)
        or previous is None
    ):
        raise WebError("unmanaged_production_link")
    return previous, linked is not None


def apply(stage: str) -> dict:
    if stage not in ("prepare-http", "enable-tls"):
        raise WebError("unsupported_stage")
    # These probes run before creating even a lock or temporary file.
    runtime_profile.validate_platform()
    identity = runtime_profile.mirror_identity()
    versions = configurations()
    site = ROOT / "etc/nginx/sites-available/sudo-production"
    link = ROOT / "etc/nginx/sites-enabled/sudo-production"
    state = ROOT / "var/lib/sudo-production"
    marker = state / ".managed"
    paths = (state / "acme", state / "acme/.well-known", state / "acme/.well-known/acme-challenge")
    for path in (site.parent, link.parent, state.parent):
        ancestors(path)
    inspect_site(site, link, versions)
    if metadata(state) is not None:
        directory(state)
        if read_file(marker, private=True) != MARKER:
            raise WebError("unmanaged_production_directory")
        for path in paths:
            if metadata(path) is not None:
                directory(path)
    if stage == "enable-tls":
        certificate()
    run(["nginx", "-t"])
    run(["systemctl", "is-active", "--quiet", "nginx"])
    created = []
    try:
        if metadata(state) is None:
            make_directory(state)
            created.append(state)
            atomic_write(marker, MARKER, 0o600)
        with exclusive(state):
            previous, linked = inspect_site(site, link, versions)
            # Preparing ACME on an already secured host must never remove TLS.
            desired = (
                versions[1] if stage == "enable-tls" or previous == versions[1] else versions[0]
            )
            for path in paths:
                if metadata(path) is None:
                    make_directory(path)
                    created.append(path)
                directory(path)
            changed = previous != desired or not linked
            if changed:
                reload_attempted = False
                try:
                    atomic_write(site, desired)
                    if not linked:
                        os.symlink(str(site), link)
                    run(["nginx", "-t"])
                    reload_attempted = True
                    run(["systemctl", "reload", "nginx"])
                except (OSError, WebError, subprocess.SubprocessError) as error:
                    try:
                        if not linked and metadata(link) is not None:
                            link.unlink()
                        if previous is None:
                            site.unlink(missing_ok=True)
                        else:
                            atomic_write(site, previous)
                        run(["nginx", "-t"])
                        if reload_attempted:
                            run(["systemctl", "reload", "nginx"])
                    except (OSError, WebError, subprocess.SubprocessError) as rollback_error:
                        raise WebError("rollback_failed:" + str(rollback_error)) from error
                    raise WebError("activation_failed_configuration_restored") from error
    except (OSError, WebError, subprocess.SubprocessError):
        for path in reversed(created):
            if path == state:
                marker.unlink(missing_ok=True)
            try:
                path.rmdir()
            except OSError:
                pass
        raise
    return {
        "result": "changed" if changed else "unchanged",
        "stage": "maintenance-tls" if desired == versions[1] else "acme-http",
        "domain": DOMAIN,
        "public_ipv4": identity["public_ipv4"],
        "acme_webroot": "/var/lib/sudo-production/acme",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("prepare-http", "enable-tls"))
    arguments = parser.parse_args()
    try:
        result = apply(arguments.stage)
    except (
        OSError,
        ValueError,
        WebError,
        runtime_profile.ProfileError,
        subprocess.SubprocessError,
    ) as error:
        reason = (
            str(error)
            if isinstance(error, (WebError, runtime_profile.ProfileError))
            else "host_operation_failed"
        )
        print(json.dumps({"result": "refused", "reason": reason}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
