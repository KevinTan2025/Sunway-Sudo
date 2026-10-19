#!/usr/bin/python3
"""Trusted, root-owned release installer; receives an archive on stdin."""

from __future__ import annotations

from contextlib import closing
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

BASE = Path("/opt/sudo")
RELEASES = BASE / "releases"
STATE = Path("/var/lib/sudo-mirror")
WORK = Path("/var/lib/sudo-deploy")
CURRENT = BASE / "current"
MAX_ARCHIVE = 128 * 1024**2
MAX_EXPANDED = 256 * 1024**2
INSTALLED_PROFILES = {
    Path("/usr/local/sbin/sudo-deploy-release").absolute(): "development",
    Path("/usr/local/sbin/sudo-deploy-production-release").absolute(): "production",
}


def validate_install_host(profile: str) -> None:
    """Load the host guard from the root-owned installer directory, never PYTHONPATH."""
    source = Path(__file__).absolute()
    if source in INSTALLED_PROFILES:
        if profile != INSTALLED_PROFILES[source]:
            raise ValueError("installed_target_profile_is_fixed")
    elif source.name != "deploy_release.py" or source.parent.name != "deploy":
        raise ValueError("unexpected_installer_location")
    guard = source.parent / "runtime_profile.py"
    for directory in (guard.parent, *guard.parent.parents):
        metadata = directory.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
            raise ValueError("unsafe_host_guard_directory")
    original = guard.lstat()
    if not stat.S_ISREG(original.st_mode):
        raise ValueError("unsafe_host_guard_file")
    descriptor = os.open(guard, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
            or metadata.st_size > 65536
        ):
            raise ValueError("unsafe_host_guard_file")
        if (original.st_dev, original.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise ValueError("host_guard_file_changed")
        content = stream.read(65537)
    if len(content) > 65536:
        raise ValueError("unsafe_host_guard_file")
    namespace = {"__name__": "_trusted_runtime_profile", "__file__": str(guard)}
    exec(compile(content, str(guard), "exec"), namespace)
    namespace["validate_install_target"](profile)


def validate_manifest(manifest: object, commit: str, names: set[str]) -> dict:
    if (
        not isinstance(manifest, dict)
        or type(manifest.get("format")) is not int
        or manifest["format"] != 1
        or manifest.get("commit") != commit
        or not isinstance(manifest.get("version"), str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,79}", manifest["version"])
        or type(manifest.get("run_id")) is not int
        or manifest["run_id"] < 0
        or not isinstance(manifest.get("files"), dict)
        or set(manifest["files"]) != names - {"manifest.json"}
    ):
        raise ValueError("manifest identity or file inventory is invalid")
    for entry in manifest["files"].values():
        if (
            not isinstance(entry, dict)
            or set(entry) != {"sha256", "bytes"}
            or not isinstance(entry["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
            or type(entry["bytes"]) is not int
            or entry["bytes"] < 0
        ):
            raise ValueError("manifest file metadata is invalid")
    return manifest


def execute(command: list[str], *, user: str | None = None, env=None):
    if user:
        command = ["runuser", "-u", user, "--", *command]
    subprocess.run(command, check=True, env=env)


def unpack_verified(archive: Path, destination: Path, commit: str) -> dict:
    members = []
    names: set[str] = set()
    size = 0
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle:
            name = PurePosixPath(member.name)
            if (
                not member.isfile()
                or member.size < 0
                or name.is_absolute()
                or ".." in name.parts
                or "\\" in member.name
                or member.name in names
                or member.name != str(name)
            ):
                raise ValueError("archive contains an unsafe or duplicate path")
            if not (
                member.name in {"manifest.json", "requirements.txt"}
                or member.name.startswith("frontend/")
                or (member.name.startswith("wheels/") and member.name.endswith(".whl"))
            ):
                raise ValueError("unexpected release content")
            names.add(member.name)
            members.append(member)
            size += member.size
            if len(members) > 4096 or size > MAX_EXPANDED:
                raise ValueError("release exceeds extraction limits")
        if not {"manifest.json", "requirements.txt", "frontend/index.html"} <= names:
            raise ValueError("release is missing required files")
        manifest_member = next(m for m in members if m.name == "manifest.json")
        if manifest_member.size > 2 * 1024**2:
            raise ValueError("manifest too large")
        manifest = validate_manifest(json.load(bundle.extractfile(manifest_member)), commit, names)
        for member in members:
            path = destination / member.name
            path.parent.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            with bundle.extractfile(member) as source, path.open("xb") as output:
                while data := source.read(1024 * 1024):
                    digest.update(data)
                    output.write(data)
            if member.name != "manifest.json":
                expected = manifest["files"][member.name]
                if expected != {"sha256": digest.hexdigest(), "bytes": member.size}:
                    raise ValueError("release content does not match its manifest")
    pins = (destination / "requirements.txt").read_text().splitlines()
    if not all(
        not line.strip()
        or line.startswith("#")
        or re.fullmatch(
            r'[A-Za-z0-9][A-Za-z0-9_.-]*==[A-Za-z0-9_.+!-]+(?:; sys_platform == "win32")?',
            line.strip(),
        )
        for line in pins
    ):
        raise ValueError("requirements must contain only exact package pins")
    return manifest


def ownership(root: Path, user: str, group: str):
    import grp
    import pwd

    uid, gid = pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid
    for folder, directories, files in os.walk(root, followlinks=False):
        os.chown(folder, uid, gid)
        os.chmod(folder, 0o750)
        for name in directories + files:
            path = Path(folder) / name
            os.chown(path, uid, gid, follow_symlinks=False)
            if path.is_symlink():
                continue
            os.chmod(path, 0o750 if path.is_dir() or path.parent.name == "bin" else 0o640)


def switch(target: Path | None):
    link = BASE / ".next-release"
    link.unlink(missing_ok=True)
    if target is None:
        CURRENT.unlink(missing_ok=True)
    else:
        link.symlink_to(target)
        link.replace(CURRENT)


def secure_directory(path: Path, mode: int, group: int):
    if path.is_symlink():
        raise ValueError(f"managed directory cannot be a symlink: {path}")
    path.mkdir(parents=True, exist_ok=True)
    if not path.is_dir():
        raise ValueError(f"managed directory is not a directory: {path}")
    os.chown(path, 0, group)
    os.chmod(path, mode)


def read_regular(path: Path, *, limit: int = 2 * 1024**2) -> bytes:
    """Never follow a mutable application-state symlink as root."""
    with os.fdopen(
        os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)),
        "rb",
    ) as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError(f"expected a regular file: {path}")
        data = source.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"file exceeds read limit: {path}")
        return data


def atomic_write(path: Path, data: bytes, *, mode: int = 0o600, uid: int = 0, gid: int = 0):
    """Write through our own descriptor, then replace (not follow) the destination."""
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    temporary = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as output:
            os.fchmod(output.fileno(), mode)
            os.fchown(output.fileno(), uid, gid)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def backup_database(database: Path, backup: Path):
    # Services are stopped. Open source files without following symlinks, then let
    # SQLite recover/checkpoint a private copy instead of opening app-owned paths.
    snapshot = backup.parent / "database-snapshot"
    snapshot.mkdir(mode=0o700)
    for suffix in ("", "-wal"):
        source_path = Path(str(database) + suffix)
        try:
            descriptor = os.open(
                source_path,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            )
        except FileNotFoundError:
            if suffix:
                continue
            raise
        with os.fdopen(descriptor, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("database snapshot source is not a regular file")
            with (snapshot / source_path.name).open("xb") as target:
                shutil.copyfileobj(source, target)
    with (
        closing(sqlite3.connect(snapshot / database.name)) as source,
        closing(sqlite3.connect(backup)) as copy,
    ):
        source.backup(copy)
        if copy.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("database backup failed integrity verification")
    os.chmod(backup, 0o600)


def restore_database(backup: Path, database: Path, uid: int, gid: int):
    # Replace from a private file; do not copy into/chown a path controlled by
    # the application account, which could otherwise be a symlink.
    descriptor, temporary = tempfile.mkstemp(prefix=".state-restore-", dir=database.parent)
    temporary = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as output, backup.open("rb") as source:
            os.fchmod(output.fileno(), 0o640)
            os.fchown(output.fileno(), uid, gid)
            shutil.copyfileobj(source, output)
            output.flush()
            os.fsync(output.fileno())
        for suffix in ("-wal", "-shm"):
            Path(str(database) + suffix).unlink(missing_ok=True)
        temporary.replace(database)
    finally:
        temporary.unlink(missing_ok=True)


def verify_existing_release(final: Path, manifest: dict):
    if not final.is_dir() or final.is_symlink():
        raise ValueError("existing release must be a managed directory")
    for path in [final, *final.rglob("*")]:
        metadata = path.lstat()
        if metadata.st_uid != 0 or (not path.is_symlink() and metadata.st_mode & 0o022):
            raise ValueError(
                "existing release must be owned by root and not writable by other users"
            )
    existing = validate_manifest(
        json.loads(read_regular(final / "manifest.json")),
        manifest["commit"],
        set(manifest["files"]) | {"manifest.json"},
    )
    if any(
        existing.get(key) != manifest.get(key) for key in ("format", "commit", "version", "files")
    ):
        raise ValueError("a different artifact already exists for this commit")
    for name, metadata in manifest["files"].items():
        path = final / name
        if any(
            part.is_symlink() for part in [path, *path.parents][: len(PurePosixPath(name).parts)]
        ):
            raise ValueError("existing release content cannot be a symlink")
        with path.open("rb") as content:
            actual = hashlib.file_digest(content, "sha256").hexdigest()
        if actual != metadata["sha256"] or path.stat().st_size != metadata["bytes"]:
            raise ValueError("existing release content differs from its manifest")


def check_health(commit: str, environment: str | None = None):
    failure = "API did not become ready"
    for _ in range(30):
        try:
            with urllib.request.urlopen("http://127.0.0.1:8000/readyz", timeout=2) as response:
                if response.status != 200:
                    raise ValueError("API is not ready")
            with urllib.request.urlopen(
                "http://127.0.0.1:8000/api/v1/version", timeout=2
            ) as response:
                body = json.load(response)
                if body.get("commit") != commit:
                    raise ValueError("API commit does not match the deployed artifact")
                if environment is not None and body.get("environment") != environment:
                    raise ValueError("API environment does not match the deployment target")
            return
        except Exception as exc:
            failure = type(exc).__name__ + ": " + str(exc)
            time.sleep(1)
    raise RuntimeError(failure)


WRITER_NAMES = (
    "sudo-monitor",
    "sudo-packages",
    "sudo-metrics",
    "sudo-iso-discovery",
    "sudo-iso-worker",
    "sudo-iso-reconcile",
)


def writer_units() -> dict[str, tuple[bool, bool]]:
    states = {}
    for unit in [name + suffix for name in WRITER_NAMES for suffix in (".timer", ".service")]:
        result = subprocess.run(
            ["systemctl", "show", unit, "--property=LoadState", "--property=ActiveState"],
            capture_output=True,
            text=True,
        )
        properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        load = properties.get("LoadState")
        if load == "not-found":
            states[unit] = (False, False)
            continue
        if result.returncode or load != "loaded" or not properties.get("ActiveState"):
            raise RuntimeError(f"cannot determine writer unit state: {unit}")
        states[unit] = (True, properties["ActiveState"] in {"active", "activating", "reloading"})
    return states


def stop_writers(states: dict[str, tuple[bool, bool]]):
    # Stop every schedule first, then wait for every writer's cgroup to exit.
    for suffix in (".timer", ".service"):
        units = [unit for unit, (loaded, _) in states.items() if loaded and unit.endswith(suffix)]
        if units:
            execute(["systemctl", "stop", *units])
    execute(["systemctl", "stop", "sudo-api.service"])


def restore_writers(states: dict[str, tuple[bool, bool]]):
    timers = [unit for unit, (_, active) in states.items() if active and unit.endswith(".timer")]
    if timers:
        execute(["systemctl", "start", *timers])
    # A manually started oneshot may not have an active timer. Resume it without
    # making deployment wait for a full ISO transfer. Its own recovery is fenced.
    manual = [
        unit
        for unit, (_, active) in states.items()
        if active
        and unit.endswith(".service")
        and not states.get(unit.removesuffix(".service") + ".timer", (False, False))[1]
    ]
    if manual:
        execute(["systemctl", "start", "--no-block", *manual])


def install(commit: str, profile: str = "development"):
    import fcntl
    import grp
    import pwd

    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("expected a complete commit SHA")
    if os.geteuid() != 0:
        raise PermissionError("installer must run as root")
    validate_install_host(profile)
    # The source profile and installed command are validated before any mutation.
    production = profile == "production"

    def health(sha: str):
        if production:
            check_health(sha, "production")
        else:
            check_health(sha)

    code_gid = grp.getgrnam("sudo-code").gr_gid
    app_uid = pwd.getpwnam("sudo-app").pw_uid
    app_gid = grp.getgrnam("sudo-app").gr_gid
    secure_directory(BASE, 0o755, 0)
    secure_directory(RELEASES, 0o751, code_gid)
    secure_directory(WORK, 0o710, code_gid)
    lock_fd = os.open(
        WORK / "deploy.lock",
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(lock_fd, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        staging = Path(tempfile.mkdtemp(prefix="release-", dir=WORK))
        archive = staging / "incoming.tar.gz"
        candidate = staging / "content"
        candidate.mkdir()
        old = None
        database = STATE / "state.sqlite3"
        backup = staging / "state.sqlite3.backup"
        backup_ready = False
        database_existed = False
        migration_started = False
        writers_touched = False
        preserve_staging = False
        writer_states = {}
        final = RELEASES / commit
        created_release = False
        success_record = WORK / "last-success.json"
        deployment_record = STATE / "deployment.json"
        previous_records = {}
        records_touched = False
        previous_release = None
        try:
            if CURRENT.is_symlink():
                old = CURRENT.resolve(strict=True)
                if (
                    old.parent != RELEASES
                    or not old.is_dir()
                    or not re.fullmatch(r"[0-9a-f]{40}", old.name)
                ):
                    raise ValueError("current release is outside the managed release directory")
            elif CURRENT.exists():
                raise ValueError("current release must be a managed symlink")
            if final.is_symlink():
                raise ValueError("release directory cannot be a symlink")
            total = 0
            with archive.open("xb") as output:
                while data := sys.stdin.buffer.read(1024 * 1024):
                    total += len(data)
                    if total > MAX_ARCHIVE:
                        raise ValueError("archive exceeds upload limit")
                    output.write(data)
            if shutil.disk_usage(WORK).free < 2 * 1024**3:
                raise ValueError("at least 2 GiB free disk space is required for deployment")
            manifest = unpack_verified(archive, candidate, commit)
            if success_record.exists() and manifest["run_id"]:
                last = json.loads(read_regular(success_record))
                if not isinstance(last, dict) or type(last.get("run_id")) is not int:
                    raise ValueError("last successful deployment record is invalid")
                if manifest["run_id"] < last.get("run_id", 0):
                    raise ValueError("a newer workflow has already deployed successfully")
            if final.exists():
                verify_existing_release(final, manifest)
            else:
                candidate.rename(final)
                created_release = True
                ownership(final, "sudo-deploy", "sudo-code")
                execute(["python3", "-m", "venv", str(final / ".venv")], user="sudo-deploy")
                app_wheels = list((final / "wheels").glob("sudo_mirror-*.whl"))
                if len(app_wheels) != 1:
                    raise ValueError("expected exactly one application wheel")
                python = str(final / ".venv/bin/python")
                execute(
                    [
                        python,
                        "-m",
                        "pip",
                        "install",
                        "--no-index",
                        "--no-deps",
                        "--find-links",
                        str(final / "wheels"),
                        "-r",
                        str(final / "requirements.txt"),
                        str(app_wheels[0]),
                    ],
                    user="sudo-deploy",
                )
                execute([python, "-m", "pip", "check"], user="sudo-deploy")
                ownership(final, "root", "sudo-code")
                ownership(final / "frontend", "root", "www-data")
                os.chmod(final, 0o751)
                atomic_write(
                    final / "release.env",
                    f"SUDO_COMMIT={commit}\nSUDO_VERSION={manifest['version']}\n".encode(),
                    mode=0o640,
                    gid=code_gid,
                )
            for path in (success_record, deployment_record):
                try:
                    previous_records[path] = read_regular(path)
                except FileNotFoundError:
                    previous_records[path] = None
            previous_release = old
            if old == final:
                # A same-SHA retry must not prune the actual rollback release.
                previous_release = None
                if previous_records[success_record] is not None:
                    prior_record = json.loads(previous_records[success_record])
                    prior_commit = (
                        prior_record.get("previous_commit")
                        if isinstance(prior_record, dict)
                        else None
                    )
                    if (
                        isinstance(prior_commit, str)
                        and re.fullmatch(r"[0-9a-f]{40}", prior_commit)
                        and prior_commit != commit
                    ):
                        prior_path = RELEASES / prior_commit
                        if prior_path.is_dir() and not prior_path.is_symlink():
                            previous_release = prior_path
            writer_states = writer_units()
            writers_touched = True
            stop_writers(writer_states)
            if database.is_symlink():
                raise ValueError("application database cannot be a symlink")
            database_existed = database.exists()
            if database_existed:
                backup_database(database, backup)
                backup_ready = True
            environment = dict(os.environ)
            environment.update(
                SUDO_ENVIRONMENT="production" if production else "development",
                SUDO_STATE_DIR=str(STATE),
                SUDO_DB_PATH=str(database),
                SUDO_PUBLIC_BASE_URL=(
                    "https://sudo.kevin.moe" if production else "https://dev.sudo.kevin.moe"
                ),
                SUDO_COMMIT=commit,
                SUDO_VERSION=manifest["version"],
            )
            migration_started = True
            execute(
                [str(final / ".venv/bin/python"), "-m", "sudo_mirror", "init-db"],
                user="sudo-app",
                env=environment,
            )
            switch(final)
            execute(["systemctl", "start", "sudo-api.service"])
            health(commit)
            record = {
                "commit": commit,
                "version": manifest["version"],
                "run_id": manifest["run_id"],
                "previous_commit": previous_release.name if previous_release else None,
                "completed_at": time.time(),
            }
            encoded = (json.dumps(record, indent=2) + "\n").encode()
            records_touched = True
            atomic_write(deployment_record, encoded, mode=0o640, gid=app_gid)
            atomic_write(success_record, encoded)
            restore_writers(writer_states)
        except Exception:
            if writers_touched:
                preserve_staging = True
                try:
                    stop_writers(writer_states)
                    if migration_started:
                        if backup_ready:
                            restore_database(backup, database, app_uid, app_gid)
                        elif not database_existed:
                            for path in (
                                database,
                                Path(str(database) + "-wal"),
                                Path(str(database) + "-shm"),
                            ):
                                path.unlink(missing_ok=True)
                    switch(old)
                    if records_touched:
                        for path, content in previous_records.items():
                            if content is None:
                                path.unlink(missing_ok=True)
                            else:
                                atomic_write(
                                    path,
                                    content,
                                    mode=0o640 if path == deployment_record else 0o600,
                                    gid=app_gid if path == deployment_record else 0,
                                )
                    if old:
                        execute(["systemctl", "start", "sudo-api.service"])
                        health(old.name)
                    restore_writers(writer_states)
                    preserve_staging = False
                    print(
                        json.dumps(
                            {"deployment_failed": commit, "restored": old.name if old else None}
                        ),
                        file=sys.stderr,
                    )
                except Exception as rollback_error:
                    raise RuntimeError(
                        f"rollback incomplete; recovery files retained at {staging}"
                    ) from rollback_error
            if created_release and (not CURRENT.is_symlink() or CURRENT.resolve() != final):
                try:
                    shutil.rmtree(final)
                except OSError as cleanup_error:
                    print(
                        json.dumps(
                            {
                                "warning": "failed release cleanup failed",
                                "error": str(cleanup_error),
                            }
                        ),
                        file=sys.stderr,
                    )
            raise
        else:
            # The deployment has committed. Housekeeping must not misreport it as
            # failed or roll back a healthy service after metadata was published.
            try:
                keep = {final, previous_release}
                for prior in RELEASES.iterdir():
                    if (
                        prior not in keep
                        and prior.is_dir()
                        and not prior.is_symlink()
                        and re.fullmatch(r"[0-9a-f]{40}", prior.name)
                    ):
                        shutil.rmtree(prior)
            except OSError as cleanup_error:
                print(
                    json.dumps({"warning": "release pruning failed", "error": str(cleanup_error)}),
                    file=sys.stderr,
                )
            print(
                json.dumps(
                    {
                        "deployed": commit,
                        "previous": previous_release.name if previous_release else None,
                        "health": "passed",
                    }
                )
            )
        finally:
            if not preserve_staging:
                try:
                    shutil.rmtree(staging)
                except OSError as cleanup_error:
                    print(
                        json.dumps(
                            {"warning": "staging cleanup failed", "error": str(cleanup_error)}
                        ),
                        file=sys.stderr,
                    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit")
    fixed = INSTALLED_PROFILES.get(Path(__file__).absolute())
    if fixed == "production":
        # A sudoers wildcard cannot turn the installed production command into a
        # general provisioning entry point. Reject --profile at argument parsing.
        parser.set_defaults(profile=fixed)
    else:
        parser.add_argument(
            "--profile",
            choices=("production", "mirror-development", "development", "ci-reduced"),
            default="development",
        )
    arguments = parser.parse_args()
    install(arguments.commit, arguments.profile)


if __name__ == "__main__":
    main()
