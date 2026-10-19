"""Encrypted production checkpoints; offline extraction is never a live restore.

The CLI requires root/Linux. Pure archive/decryption functions can be used by an
owner-controlled Windows verifier which independently checks its directory ACLs
and identity-file ACL. No private identity is needed on the production server.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import importlib
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace


ROOT = Path("/")
SOURCE = Path(__file__).resolve().parents[1]
DATABASE_LIMIT = 32 * 1024**2
CONFIG_LIMIT = 256 * 1024
ARCHIVE_LIMIT = DATABASE_LIMIT + 8 * CONFIG_LIMIT
CIPHERTEXT_LIMIT = ARCHIVE_LIMIT + 1024**2
ROOT_RESERVE = 5 * 1024**3
SQLITE_TIMEOUT = 15
SNAPSHOT_TIMEOUT = 35
SOURCE_FILES = (
    "scripts/production_checkpoint.py",
    "scripts/recovery_bundle.py",
    "deploy/runtime_profile.py",
    "deploy/deploy_release.py",
    "deploy/physical_storage.py",
    "deploy/production_storage.py",
    "deploy/production-apt-maintenance.conf",
    "deploy/production-prometheus-storage.conf",
    "deploy/management_vpn.py",
    "deploy/production_management_vpn.py",
    "deploy/production_platform.py",
    "deploy/iso-production.toml",
    "deploy/sudo-iso-reconcile.service",
    "deploy/sudo-iso-reconcile.timer",
)
# Archive names are deliberately flat. These are data, never installation targets.
FILES = {
    "app.env": ("/etc/sudo-mirror/app.env", 0o640),
    "iso.toml": ("/etc/sudo-mirror/iso.toml", 0o640),
    "operator-auth": ("/etc/nginx/sudo-production.htpasswd", 0o640),
    "grafana-admin-password": ("/etc/sudo-observability/secrets/grafana-admin-password", 0o600),
    "grafana-secret-key": ("/etc/sudo-observability/secrets/grafana-secret-key", 0o600),
    "management-wireguard": ("/etc/wireguard/wg-sudo-prod.conf", 0o600),
    "management-ssh": ("/etc/ssh/sshd_config.d/00-sudo-production-management.conf", 0o600),
    "ssh-main": ("/etc/ssh/sshd_config", 0o644),
    "management-confirmed.json": ("/var/lib/sudo-production-management/confirmed", 0o600),
    "storage-state.json": ("/var/lib/sudo-production-storage/current.json", 0o600),
    "iso-reconcile.service": ("/etc/systemd/system/sudo-iso-reconcile.service", 0o644),
    "iso-reconcile.timer": ("/etc/systemd/system/sudo-iso-reconcile.timer", 0o644),
}
NAMES = set(FILES) | {
    "state.sqlite3",
    "source-manifest.json",
    "platform-state.json",
    "release-manifest.json",
    "release.env",
    "checkpoint-evidence.json",
}


class CheckpointError(RuntimeError):
    pass


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def full_commit(value: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        raise CheckpointError("full_commit_required")


def root_required() -> None:
    if os.name != "posix" or os.geteuid() != 0:
        raise CheckpointError("root_posix_required")


def dependencies():
    for directory in (SOURCE / "scripts", SOURCE / "deploy"):
        if str(directory) not in sys.path:
            sys.path.insert(0, str(directory))
    modules = {}
    for name in (
        "recovery_bundle",
        "runtime_profile",
        "production_storage",
        "production_management_vpn",
        "production_platform",
    ):
        module = importlib.import_module(name)
        folder = "scripts" if name == "recovery_bundle" else "deploy"
        if Path(module.__file__).resolve() != (SOURCE / folder / (name + ".py")).resolve():
            raise CheckpointError("dependency_source_mismatch")
        modules[name] = module
    return SimpleNamespace(**modules)


def decode(content: bytes):
    # Duplicate keys and NaN are invalid in all trusted manifests.
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise CheckpointError("duplicate_manifest_key")
            result[key] = value
        return result

    try:
        return json.loads(
            content,
            object_pairs_hook=pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
        )
    except (ValueError, UnicodeError) as error:
        raise CheckpointError("invalid_manifest_json") from error


def directories(path: Path, *, private=False) -> None:
    for parent in reversed((path, *path.parents)):
        item = parent.lstat()
        if not stat.S_ISDIR(item.st_mode) or item.st_uid != 0 or item.st_mode & 0o022:
            raise CheckpointError("unsafe_root_directory")
    if private and stat.S_IMODE(path.stat().st_mode) != 0o700:
        raise CheckpointError("private_directory_mode_required")


def bounded_read(path: Path, limit: int, *, uid=None, mode=None, trusted_parents=False) -> bytes:
    if trusted_parents:
        directories(path.parent)
    before = path.lstat()
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_size > limit
        or uid is not None
        and before.st_uid != uid
        or mode is not None
        and stat.S_IMODE(before.st_mode) != mode
    ):
        raise CheckpointError("unsafe_or_oversized_file")
    descriptor = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise CheckpointError("file_identity_changed")
        if (opened.st_size, opened.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
            raise CheckpointError("file_changed_before_read")
        content = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    # Windows path stat reports creation time as ctime on some Python versions,
    # while descriptor fstat reports change time; compare like-for-like handles.
    if len(content) > limit or (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        raise CheckpointError("file_changed_or_oversized")
    return content


def read_root(path: Path, limit=CONFIG_LIMIT, *, mode=None) -> bytes:
    content = bounded_read(path, limit, uid=0, mode=mode, trusted_parents=True)
    if path.lstat().st_mode & 0o022:
        raise CheckpointError("root_file_writable_by_others")
    return content


def write_new(path: Path, content: bytes) -> None:
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600
    )
    with os.fdopen(descriptor, "wb") as stream:
        if os.name == "posix":
            os.fchmod(stream.fileno(), 0o600)
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def sync_directory(path: Path) -> None:
    if os.name == "posix":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def publish_ciphertext(path: Path, content: bytes) -> None:
    """Atomic no-replace publication on the same filesystem, including a late collision."""
    directories(path.parent, private=True)
    with tempfile.TemporaryDirectory(prefix=".checkpoint-publish-", dir=path.parent) as folder:
        temporary = Path(folder) / "ciphertext"
        write_new(temporary, content)
        os.link(temporary, path, follow_symlinks=False)
        temporary.unlink()
        sync_directory(path.parent)


def validate_source_manifest(content: bytes) -> dict:
    value = decode(content)
    if not isinstance(value, dict) or set(value) != {"format", "commit", "files"}:
        raise CheckpointError("invalid_source_manifest")
    full_commit(value["commit"])
    if (
        type(value["format"]) is not int
        or value["format"] != 1
        or (not isinstance(value["files"], dict) or set(value["files"]) != set(SOURCE_FILES))
    ):
        raise CheckpointError("invalid_source_inventory")
    if any(
        not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v)
        for v in value["files"].values()
    ):
        raise CheckpointError("invalid_source_digest")
    return value


def verify_source(path: Path, expected_sha256: str) -> tuple[bytes, dict]:
    content = read_root(path)
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or digest(content) != expected_sha256:
        raise CheckpointError("source_manifest_digest_mismatch")
    manifest = validate_source_manifest(content)
    for name, checksum in manifest["files"].items():
        if digest(read_root(SOURCE / name, 1024 * 1024)) != checksum:
            raise CheckpointError("source_file_digest_mismatch")
    return content, manifest


def environment_values(content: bytes) -> dict:
    result = {}
    for line in content.decode().splitlines():
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"SUDO_[A-Z_]+", name) or name in result:
            raise CheckpointError("invalid_environment_entry")
        result[name] = value
    return result


def validate_ssh_main(content: bytes) -> None:
    try:
        text = content.decode("utf-8")
    except UnicodeError as error:
        raise CheckpointError("invalid_ssh_main_encoding") from error
    if len(content) > CONFIG_LIMIT or "\x00" in text:
        raise CheckpointError("invalid_ssh_main_content")
    directives = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    # OpenSSH keeps the first value of each option. Our drop-in must be read
    # before the provider's original settings, whose historical bytes are kept.
    if not directives or directives[0] != "Include /etc/ssh/sshd_config.d/*.conf":
        raise CheckpointError("ssh_main_requires_first_include")


def validate_configuration(contents: dict[str, bytes], commit: str, deps=None) -> dict:
    deps = deps or dependencies()
    full_commit(commit)
    if set(contents) != NAMES:
        raise CheckpointError("checkpoint_inventory_mismatch")
    if environment_values(contents["app.env"]) != environment_values(
        deps.production_platform.environment()
    ):
        raise CheckpointError("production_environment_mismatch")
    # The initial production scope/budget is deliberately exact, not arbitrary TOML.
    if contents["iso.toml"] != (SOURCE / "deploy/iso-production.toml").read_bytes():
        raise CheckpointError("production_iso_policy_mismatch")
    for suffix in ("service", "timer"):
        if (
            contents["iso-reconcile." + suffix]
            != (SOURCE / ("deploy/sudo-iso-reconcile." + suffix)).read_bytes()
        ):
            raise CheckpointError("production_daily_unit_mismatch")
    if not re.fullmatch(rb"kevin:\$2[by]\$12\$[./A-Za-z0-9]{53}\n", contents["operator-auth"]):
        raise CheckpointError("production_operator_hash_invalid")
    for name in ("grafana-admin-password", "grafana-secret-key"):
        if not 16 <= len(contents[name].strip()) <= 1024 or b"\x00" in contents[name]:
            raise CheckpointError("monitoring_credential_invalid")
    deps.production_management_vpn.validate_config(contents["management-wireguard"].decode())
    if contents["management-ssh"].decode() != deps.production_management_vpn.ssh_policy():
        raise CheckpointError("production_management_policy_mismatch")
    validate_ssh_main(contents["ssh-main"])
    confirmed = decode(contents["management-confirmed.json"])
    if not isinstance(confirmed, dict) or confirmed.get("profile") != "production":
        raise CheckpointError("production_management_confirmation_invalid")
    full_commit(confirmed.get("commit"))
    proof = confirmed.get("external_boundary", {})
    if (
        not re.fullmatch(r"[0-9a-f]{32}", str(confirmed.get("nonce", "")))
        or proof.get("nonce") != confirmed["nonce"]
        or proof.get("origin") != "89.23.82.43"
        or proof.get("origin_ipv6") != "2a0f:1cc6:bab1::43"
        or any(
            proof.get(k) is not True
            for k in (
                "public_root_key_auth_denied",
                "public_admin_port_closed",
                "public_ipv6_root_key_auth_denied",
                "public_ipv6_admin_port_closed",
            )
        )
        or any(
            type(confirmed.get(k)) not in (int, float) or not math.isfinite(confirmed[k])
            for k in ("started",)
        )
        or type(proof.get("observed_at")) not in (int, float)
        or not math.isfinite(proof["observed_at"])
        or proof["observed_at"] < confirmed["started"]
    ):
        raise CheckpointError("production_confirmation_proof_invalid")
    storage = decode(contents["storage-state.json"])
    deps.production_storage.validate_journal(storage)
    if storage["phase"] != "committed" or set(storage["new"]) != {"apt", "metrics"}:
        raise CheckpointError("committed_production_storage_required")
    platform = decode(contents["platform-state.json"])
    if (
        not isinstance(platform, dict)
        or platform.get("profile") != "production"
        or platform.get("state") != "configured"
        or not isinstance(platform.get("files"), dict)
    ):
        raise CheckpointError("configured_production_platform_required")
    full_commit(platform.get("source_commit"))
    release = decode(contents["release-manifest.json"])
    if (
        not isinstance(release, dict)
        or release.get("commit") != commit
        or release.get("format") != 1
        or not isinstance(release.get("files"), dict)
    ):
        raise CheckpointError("release_manifest_mismatch")
    lines = contents["release.env"].decode().splitlines()
    if [line for line in lines if line.startswith("SUDO_COMMIT=")] != ["SUDO_COMMIT=" + commit]:
        raise CheckpointError("release_environment_mismatch")
    source = validate_source_manifest(contents["source-manifest.json"])
    evidence = decode(contents["checkpoint-evidence.json"])
    if (
        not isinstance(evidence, dict)
        or evidence.get("profile") != "production"
        or evidence.get("commit") != commit
        or evidence.get("source_commit") != source["commit"]
        or evidence.get("source_manifest_sha256") != digest(contents["source-manifest.json"])
        or evidence.get("storage", {}).get("transaction") != storage["transaction"]
        or evidence.get("identity", {}).get("public_ipv4") != "89.23.82.43"
        or evidence.get("identity", {}).get("iso_uuid") != "6ed79e36-f568-4a0d-afe7-dbab869b144f"
    ):
        raise CheckpointError("checkpoint_provenance_mismatch")
    return {"source_commit": source["commit"], "storage_transaction": storage["transaction"]}


def archive(contents: dict[str, bytes], commit: str, *, deps=None) -> bytes:
    identity = validate_configuration(contents, commit, deps)
    if any(
        len(v) > (DATABASE_LIMIT if k == "state.sqlite3" else CONFIG_LIMIT)
        for k, v in contents.items()
    ):
        raise CheckpointError("checkpoint_entry_size_limit")
    manifest = {
        "format": 1,
        "kind": "production-checkpoint",
        "profile": "production",
        "commit": commit,
        "schema_version": 5,
        **identity,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": "state_and_selected_configuration_no_content_no_live_restore",
        "files": {k: {"bytes": len(v), "sha256": digest(v)} for k, v in sorted(contents.items())},
    }
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as bundle:
        for name, content in [
            ("manifest.json", json.dumps(manifest, sort_keys=True).encode()),
            *sorted(contents.items()),
        ]:
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(content), 0o600
            bundle.addfile(item, io.BytesIO(content))
    result = output.getvalue()
    if len(result) > ARCHIVE_LIMIT:
        raise CheckpointError("checkpoint_archive_size_limit")
    return result


def validate_archive(path: Path, expected_commit: str, *, deps=None) -> tuple[dict, dict]:
    """Pure bounded verification; returns private plaintext to the caller, never logs it."""
    full_commit(expected_commit)
    raw = bounded_read(path, ARCHIVE_LIMIT)
    contents = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as bundle:
            for item in bundle:
                if (
                    item.name not in NAMES | {"manifest.json"}
                    or item.name in contents
                    or not item.isreg()
                    or item.issparse()
                    or item.pax_headers
                ):
                    raise CheckpointError("unsafe_checkpoint_member")
                limit = DATABASE_LIMIT if item.name == "state.sqlite3" else CONFIG_LIMIT
                if not 0 <= item.size <= limit:
                    raise CheckpointError("checkpoint_entry_size_limit")
                with bundle.extractfile(item) as stream:
                    content = stream.read(limit + 1)
                if len(content) != item.size:
                    raise CheckpointError("checkpoint_entry_truncated")
                contents[item.name] = content
    except tarfile.TarError as error:
        raise CheckpointError("invalid_checkpoint_archive") from error
    manifest = decode(contents.pop("manifest.json", b""))
    if (
        not isinstance(manifest, dict)
        or type(manifest.get("format")) is not int
        or manifest["format"] != 1
        or manifest.get("kind") != "production-checkpoint"
        or manifest.get("profile") != "production"
        or manifest.get("commit") != expected_commit
        or manifest.get("schema_version") != 5
        or not isinstance(manifest.get("files"), dict)
        or set(manifest["files"]) != NAMES
        or set(contents) != NAMES
    ):
        raise CheckpointError("checkpoint_manifest_identity_mismatch")
    for name, content in contents.items():
        if manifest["files"][name] != {"bytes": len(content), "sha256": digest(content)}:
            raise CheckpointError("checkpoint_content_digest_mismatch")
    identity = validate_configuration(contents, expected_commit, deps)
    if any(manifest.get(k) != v for k, v in identity.items()):
        raise CheckpointError("checkpoint_manifest_provenance_mismatch")
    return manifest, contents


SQLITE_SNAPSHOT = r"""
import os, resource, sqlite3, sys, time
from contextlib import closing
from pathlib import Path
try:
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024**2, 256 * 1024**2))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024**2, 32 * 1024**2))
    uid, gid = int(sys.argv[2]), int(sys.argv[3])
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    if os.geteuid() != uid:
        raise RuntimeError()
    started = time.monotonic()
    limit = 32 * 1024**2
    with closing(sqlite3.connect(Path(sys.argv[1]).as_uri() + '?mode=ro', uri=True, timeout=2)) as source:
        source.execute('PRAGMA trusted_schema=OFF')
        source.execute('PRAGMA query_only=ON')
        page_size = source.execute('PRAGMA page_size').fetchone()[0]
        if source.execute('PRAGMA page_count').fetchone()[0] * page_size > limit:
            raise RuntimeError()
        def progress(status, remaining, total):
            if total * page_size > limit or time.monotonic() - started > 30:
                raise RuntimeError()
        with closing(sqlite3.connect(':memory:')) as snapshot:
            source.backup(snapshot, pages=128, progress=progress, sleep=0.05)
            content = snapshot.serialize()
            if len(content) > limit:
                raise RuntimeError()
            sys.stdout.buffer.write(content)
            sys.stdout.buffer.flush()
except BaseException:
    sys.exit(1)
"""

SQLITE_VERIFY = r"""
import json, sys
from pathlib import Path
try:
    sys.path.insert(0, sys.argv[2])
    import recovery_bundle
    result = recovery_bundle.validate_database(Path(sys.argv[1]))
    print(json.dumps(result, sort_keys=True))
except BaseException:
    sys.exit(1)
"""


def validate_database_bounded(path: Path) -> dict:
    """Keep DEV validation unchanged; isolate production SQL with a hard deadline."""
    bounded_read(path, DATABASE_LIMIT)
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-c", SQLITE_VERIFY, str(path), str(SOURCE / "scripts")],
            capture_output=True,
            timeout=SQLITE_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise CheckpointError("database_validation_deadline") from error
    if result.returncode or len(result.stdout) > 1024:
        raise CheckpointError("database_validation_failed")
    counts = decode(result.stdout)
    if not isinstance(counts, dict) or set(counts) != {"packages", "releases", "jobs", "alerts"}:
        raise CheckpointError("database_validation_result_invalid")
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise CheckpointError("database_validation_result_invalid")
    return counts


def database_parent(path: Path, owner_uid: int):
    item = path.lstat()
    if (
        not stat.S_ISDIR(item.st_mode)
        or item.st_uid != owner_uid
        or stat.S_IMODE(item.st_mode) not in (0o700, 0o750)
    ):
        raise CheckpointError("unsafe_database_directory")
    return item.st_dev, item.st_ino, item.st_uid, stat.S_IMODE(item.st_mode)


def online_snapshot(database: Path, destination: Path, *, owner_uid: int, deps=None) -> dict:
    """Online backup includes committed WAL; its reader runs as the application user.

    An app-owned path can race, so root never opens it with SQLite. The child can
    read only app-accessible files and writes a bounded snapshot through a private
    inherited descriptor. The parent validates that snapshot without stopping writers.
    """
    import pwd

    parent = database_parent(database.parent, owner_uid)
    before = database.lstat()
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_uid != owner_uid
        or stat.S_IMODE(before.st_mode) != 0o640
        or before.st_size > DATABASE_LIMIT
    ):
        raise CheckpointError("database_identity_or_32mib_limit")
    if destination.exists() or destination.is_symlink():
        raise CheckpointError("snapshot_destination_exists")
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(database) + suffix)
        if sidecar.exists() or sidecar.is_symlink():
            item = sidecar.lstat()
            if (
                not stat.S_ISREG(item.st_mode)
                or item.st_nlink != 1
                or item.st_uid != owner_uid
                or item.st_mode & 0o027
            ):
                raise CheckpointError("unsafe_database_sidecar")
    write_new(destination, b"")
    descriptor = os.open(destination, os.O_WRONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "wb") as stream:
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    SQLITE_SNAPSHOT,
                    str(database),
                    str(owner_uid),
                    str(pwd.getpwuid(owner_uid).pw_gid),
                ],
                stdout=stream,
                stderr=subprocess.DEVNULL,
                timeout=SNAPSHOT_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise CheckpointError("online_snapshot_deadline") from error
        if result.returncode:
            raise CheckpointError("online_snapshot_failed")
        stream.flush()
        os.fsync(stream.fileno())
    after = database.lstat()
    if (after.st_dev, after.st_ino, after.st_uid, stat.S_IMODE(after.st_mode), after.st_nlink) != (
        before.st_dev,
        before.st_ino,
        owner_uid,
        0o640,
        1,
    ):
        raise CheckpointError("database_identity_changed")
    if database_parent(database.parent, owner_uid) != parent:
        raise CheckpointError("database_directory_identity_changed")
    if destination.stat().st_size > DATABASE_LIMIT:
        raise CheckpointError("database_32mib_limit")
    return validate_database_bounded(destination)


def platform_journal() -> bytes:
    base = ROOT / "var/lib/sudo-production-platform"
    directories(base, private=True)
    children = list(base.iterdir())
    if len(children) > 128:
        raise CheckpointError("platform_history_limit")
    candidates = sorted(p for p in children if re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{12}", p.name))
    if not candidates:
        raise CheckpointError("production_platform_journal_missing")
    return read_root(candidates[-1] / "journal.json", mode=0o600)


def production_guards(commit: str, deps) -> dict:
    identity = deps.runtime_profile.validate_profile("production", commit)
    for name in (
        "var/lib/sudo-production-storage/pending.json",
        "var/lib/sudo-production-management/pending",
        "var/lib/sudo-recovery/incomplete",
        "var/lib/sudo-recovery/pending",
    ):
        path = ROOT / name
        if path.exists() or path.is_symlink():
            raise CheckpointError("unfinished_transaction_blocks_checkpoint")
    storage = deps.production_storage.verify()
    management = deps.production_management_vpn
    management.firewall_boundary()
    management.effective_policy()
    state = management.run(
        [
            "systemctl",
            "show",
            management.ROLLBACK_UNIT + ".timer",
            "--property=ActiveState",
            "--value",
        ]
    )
    if state != "inactive":
        raise CheckpointError("management_rollback_timer_not_inactive")
    return {
        "identity": identity,
        "storage": storage,
        "management_live_policy_verified": True,
        "external_boundary_proof_is_historical": True,
    }


@contextmanager
def checkpoint_locks(deps):
    # Same order as production storage: deploy -> runtime -> physical-data.
    with ExitStack() as stack:
        stack.enter_context(deps.production_storage.migration_lock())
        # Same management lock inode, with the storage helper's nonblocking policy.
        stack.enter_context(
            deps.production_storage.shared_lock(
                deps.production_management_vpn.STATE / "transaction.lock"
            )
        )
        yield


def export_checkpoint(
    commit: str, source_manifest: Path, expected_source_sha256: str, recipient: str, output: Path
) -> dict:
    root_required()
    full_commit(commit)
    source_bytes, source = verify_source(source_manifest, expected_source_sha256)
    deps = dependencies()
    # Fail identity before lock files or output directories can be created.
    deps.runtime_profile.validate_profile("production", commit)
    if not re.fullmatch(r"age1[0-9a-z]{58}", recipient):
        raise CheckpointError("native_age_recipient_required")
    if not output.is_absolute() or output.suffix != ".age":
        raise CheckpointError("absolute_age_output_required")
    directories(output.parent, private=True)
    if output.exists() or output.is_symlink():
        raise CheckpointError("checkpoint_output_already_exists")
    if shutil.disk_usage(ROOT).free < ROOT_RESERVE + 4 * CIPHERTEXT_LIMIT:
        raise CheckpointError("checkpoint_would_violate_root_reserve")
    import pwd

    with (
        checkpoint_locks(deps),
        tempfile.TemporaryDirectory(prefix=".checkpoint-", dir=output.parent) as folder,
    ):
        work = Path(folder)
        evidence = production_guards(commit, deps)
        contents = {
            name: read_root(ROOT / path.lstrip("/"), mode=mode)
            for name, (path, mode) in FILES.items()
        }
        contents["platform-state.json"] = platform_journal()
        final = ROOT / "opt/sudo/releases" / commit
        contents["release-manifest.json"] = read_root(final / "manifest.json")
        contents["release.env"] = read_root(final / "release.env")
        contents["source-manifest.json"] = source_bytes
        directories(ROOT / "var/lib")
        counts = online_snapshot(
            ROOT / "var/lib/sudo-mirror/state.sqlite3",
            work / "snapshot.sqlite3",
            owner_uid=pwd.getpwnam("sudo-app").pw_uid,
            deps=deps,
        )
        contents["state.sqlite3"] = bounded_read(
            work / "snapshot.sqlite3", DATABASE_LIMIT, uid=0, mode=0o600
        )
        evidence.update(
            profile="production",
            commit=commit,
            source_commit=source["commit"],
            source_manifest_sha256=digest(source_bytes),
            database_counts=counts,
            database_snapshot="online_sqlite_backup",
            services_stopped=False,
            observed_at=datetime.now(timezone.utc).isoformat(),
        )
        contents["checkpoint-evidence.json"] = json.dumps(evidence, sort_keys=True).encode()
        write_new(work / "bundle.tar", archive(contents, commit, deps=deps))
        deps.recovery_bundle.age_transform(
            work / "bundle.tar", work / "bundle.age", recipient=recipient
        )
        encrypted = bounded_read(work / "bundle.age", CIPHERTEXT_LIMIT, uid=0, mode=0o600)
        # Guards and exact configuration bytes are checked again before the commit point.
        production_guards(commit, deps)
        for name, (path, mode) in FILES.items():
            if read_root(ROOT / path.lstrip("/"), mode=mode) != contents[name]:
                raise CheckpointError("configuration_changed_during_checkpoint")
        if platform_journal() != contents["platform-state.json"]:
            raise CheckpointError("platform_changed_during_checkpoint")
        publish_ciphertext(output, encrypted)
    return {
        "operation": "export",
        "result": "passed",
        "profile": "production",
        "commit": commit,
        "source_commit": source["commit"],
        "schema_version": 5,
        "sha256": digest(encrypted),
        "bytes": len(encrypted),
        "entries": len(NAMES),
        "services_stopped": False,
        "offsite_copy_verified": False,
        "live_restore_performed": False,
    }


def decrypt_and_validate(
    bundle: Path,
    identity: Path,
    work: Path,
    expected_sha256: str,
    expected_commit: str,
    *,
    age_binary="/usr/bin/age",
    deps=None,
):
    """Owner-only API. Caller must verify ACLs of work/identity on Windows.

    work must be a new private workspace; no plaintext is published elsewhere.
    Returns manifest and plaintext entries to a trusted caller, without printing.
    """
    deps = deps or dependencies()
    full_commit(expected_commit)
    workspace = work.lstat()
    if (
        not stat.S_ISDIR(workspace.st_mode)
        or any(work.iterdir())
        or os.name == "posix"
        and (workspace.st_uid != os.geteuid() or stat.S_IMODE(workspace.st_mode) != 0o700)
    ):
        raise CheckpointError("empty_private_workspace_required")
    encrypted = bounded_read(bundle, CIPHERTEXT_LIMIT)
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or digest(encrypted) != expected_sha256:
        raise CheckpointError("ciphertext_digest_mismatch")
    key = bounded_read(identity, 1024)
    lines = [line for line in key.decode().splitlines() if line and not line.startswith("#")]
    if len(lines) != 1 or not re.fullmatch(r"AGE-SECRET-KEY-1[0-9A-Z]{58}", lines[0]):
        raise CheckpointError("native_single_age_identity_required")
    # Reuse the bounded, digest-checked copy, not a source that can change during age.
    write_new(work / "input.age", encrypted)
    try:
        deps.recovery_bundle.age_transform(
            work / "input.age", work / "bundle.tar", identity=identity, binary=age_binary
        )
        manifest, contents = validate_archive(work / "bundle.tar", expected_commit, deps=deps)
        write_new(work / "verified-state.sqlite3", contents["state.sqlite3"])
        validate_database_bounded(work / "verified-state.sqlite3")
        return manifest, contents
    finally:
        for name in (
            "input.age",
            "bundle.tar",
            "verified-state.sqlite3",
            "verified-state.sqlite3-wal",
            "verified-state.sqlite3-shm",
        ):
            (work / name).unlink(missing_ok=True)


def verify_checkpoint(
    bundle: Path, identity: Path, output: Path, expected_sha256: str, expected_commit: str
) -> dict:
    root_required()
    directories(output.parent, private=True)
    if not output.is_absolute() or output.exists() or output.is_symlink():
        raise CheckpointError("new_absolute_private_directory_required")
    read_root(identity, 1024, mode=0o600)
    # Temporary plaintext remains owner-only even if verification fails.
    with tempfile.TemporaryDirectory(prefix=".checkpoint-verify-", dir=output.parent) as folder:
        work = Path(folder)
        manifest, contents = decrypt_and_validate(
            bundle, identity, work, expected_sha256, expected_commit
        )
        output.mkdir(mode=0o700)  # Exclusive creation: never overwrite or install live paths.
        try:
            for name, content in {
                "manifest.json": json.dumps(manifest, sort_keys=True).encode(),
                **contents,
            }.items():
                write_new(output / name, content)
            sync_directory(output)
            sync_directory(output.parent)
        except BaseException:
            # Keep partial extraction private and clearly incomplete for investigation.
            write_new(
                output / "INCOMPLETE",
                b"Private extraction incomplete; never use as live restore.\n",
            )
            raise
    return {
        "operation": "verify",
        "result": "passed",
        "profile": "production",
        "commit": expected_commit,
        "source_commit": manifest["source_commit"],
        "schema_version": 5,
        "entries": len(contents),
        "ciphertext_sha256": expected_sha256,
        "live_restore_performed": False,
        "extracted_private_data": True,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    export = commands.add_parser("export")
    export.add_argument("--commit", required=True)
    export.add_argument("--source-manifest", required=True, type=Path)
    export.add_argument("--expected-source-sha256", required=True)
    export.add_argument("--recipient", required=True)
    export.add_argument("--output", required=True, type=Path)
    verify = commands.add_parser("verify")
    verify.add_argument("--bundle", required=True, type=Path)
    verify.add_argument("--identity", required=True, type=Path)
    verify.add_argument("--expected-sha256", required=True)
    verify.add_argument("--expected-commit", required=True)
    verify.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    previous_umask = os.umask(0o077)
    try:
        if args.operation == "export":
            result = export_checkpoint(
                args.commit,
                args.source_manifest,
                args.expected_source_sha256,
                args.recipient,
                args.output,
            )
        else:
            result = verify_checkpoint(
                args.bundle,
                args.identity,
                args.output_dir,
                args.expected_sha256,
                args.expected_commit,
            )
        print(json.dumps(result))
        return 0
    except Exception as error:  # noqa: BLE001 - no credentials, SQL or command stderr in output.
        print(
            json.dumps(
                {
                    "operation": args.operation,
                    "result": "failed",
                    "reason": str(error)
                    if isinstance(error, CheckpointError)
                    else "checkpoint_operation_failed",
                }
            )
        )
        return 1
    finally:
        os.umask(previous_umask)


if __name__ == "__main__":
    raise SystemExit(main())
