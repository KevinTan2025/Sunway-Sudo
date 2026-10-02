from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import time

from ..database import connect, transaction
from ..queue import LeaseLost, Queue
from .config import IsoSettings
from .trust import IntegrityError, verify_signature
from .locks import exclusive_lock


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def verify_metadata(candidate: dict, directory: Path) -> None:
    for name, expected in (
        ("SHA256SUMS", candidate["manifest"]),
        (candidate["signature_name"], candidate["signature"]),
    ):
        path = directory / name
        if (
            path.is_symlink()
            or not path.is_file()
            or path.stat().st_size != len(expected)
            or path.read_bytes() != expected
        ):
            raise IntegrityError(
                "Published verification metadata differs from the trusted candidate"
            )


def verify_content(
    candidate: dict,
    directory: Path,
    settings: IsoSettings,
    distribution: str,
    heartbeat,
    *,
    metadata=False,
) -> None:
    if (
        directory.is_symlink()
        or not directory.is_dir()
        or directory.resolve() != directory.absolute()
    ):
        raise IntegrityError("Publication must be a direct directory")
    verify_signature(
        candidate["manifest"],
        candidate["signature"],
        keyring=settings.keyrings[distribution],
        allowed_fingerprints=settings.fingerprints[distribution],
        gpgv_binary=settings.gpgv_binary,
    )
    from .sources import select_image

    image = select_image(
        candidate["manifest"],
        distribution=distribution,
        version=candidate["version"],
        variant=candidate["variant"],
    )
    if image.filename != candidate["filename"] or image.sha256 != candidate["sha256"]:
        raise IntegrityError("Candidate identity differs from the signed manifest")
    if sha256(candidate["manifest"]).hexdigest() != candidate["fingerprint"]:
        raise IntegrityError("Candidate fingerprint differs from its signed manifest")
    if metadata:
        verify_metadata(candidate, directory)
    path = directory / candidate["filename"]
    if (
        path.is_symlink()
        or not path.is_file()
        or path.stat().st_size != candidate["declared_bytes"]
    ):
        raise IntegrityError("Transferred ISO size or file type is invalid")
    digest = sha256()
    with path.open("rb") as source:
        while chunk := source.read(4 * 1024 * 1024):
            digest.update(chunk)
            heartbeat()
    if digest.hexdigest() != candidate["sha256"]:
        raise IntegrityError("The transferred ISO checksum does not match the signed manifest")


class Publisher:
    def __init__(self, db_path: Path, settings: IsoSettings):
        self.db_path, self.settings = Path(db_path), settings

    def release_root(self, release_id: str) -> Path:
        if not re.fullmatch(r"[a-z0-9.-]+", release_id):
            raise IntegrityError("Invalid release identity")
        path = (
            self.settings.published_root
            / ("fixtures" if self.settings.fixture else "releases")
            / release_id
        )
        if path.resolve() != path.absolute():
            raise IntegrityError("Publication paths must not traverse symbolic links")
        return path

    def _finish(self, connection, publication: dict, candidate: dict, *, now: float) -> None:
        self._project(connection, publication, candidate, now=now)
        connection.execute(
            "UPDATE iso_publications SET state='committed',published_at=? WHERE id=?",
            (now, publication["id"]),
        )
        connection.execute(
            "UPDATE jobs SET state='succeeded',finished_at=?,lease_owner=NULL,lease_token=NULL,"
            "lease_expires_at=NULL,heartbeat_at=NULL WHERE id=?",
            (now, publication["job_id"]),
        )
        connection.execute(
            "UPDATE job_attempts SET finished_at=?,outcome='published' WHERE lease_token=?",
            (now, publication["lease_token"]),
        )
        Queue._followup(connection, candidate["release_id"], now)

    def _project(self, connection, publication: dict, candidate: dict, *, now: float) -> None:
        release_id, fingerprint = candidate["release_id"], candidate["fingerprint"]
        suffix = self.release_root(release_id).relative_to(self.settings.published_root).as_posix()
        base = f"{self.settings.public_base_url.rstrip('/')}/iso/{suffix}/versions/{publication['directory_name']}"
        connection.execute(
            "UPDATE releases SET published_fingerprint=?,published_at=?,verified_at=?,bytes=?,download_url=?,checksum_url=?,signature_url=?,"
            "state=CASE WHEN observed_fingerprint=? THEN 'UP_TO_DATE' ELSE 'UPDATE_PENDING' END,warning_code=NULL WHERE id=?",
            (
                fingerprint,
                now,
                publication["verified_at"],
                candidate["declared_bytes"],
                f"{base}/{candidate['filename']}",
                f"{base}/SHA256SUMS",
                f"{base}/{candidate['signature_name']}",
                fingerprint,
                release_id,
            ),
        )

    def publish(self, job: dict, candidate: dict, content: Path, *, verified_at: float) -> dict:
        verify_metadata(candidate, content)
        root = self.release_root(job["release_id"])
        versions = root / "versions"
        for path in (root.parent, root, versions):
            if path.is_symlink() or (path.exists() and not path.is_dir()):
                raise IntegrityError("Publication directories must not be symbolic links")
            path.mkdir(exist_ok=True, mode=0o2750)
            os.chmod(path, 0o2750)
        if content.stat().st_dev != versions.stat().st_dev:
            raise IntegrityError("Staging and publication must share a filesystem")
        allowed = {candidate["filename"], "SHA256SUMS", candidate["signature_name"]}
        if {path.name for path in content.iterdir()} != allowed:
            raise IntegrityError("The candidate publication contains an unexpected file")
        group = self.settings.published_root.stat().st_gid
        for path in content.iterdir():
            if path.is_symlink() or not path.is_file():
                raise IntegrityError("Candidate contents must be regular files")
            if path.stat().st_gid != group:
                os.chown(path, -1, group)
            os.chmod(path, 0o640)
            with path.open("rb") as source:
                os.fsync(source.fileno())
        if content.stat().st_gid != group:
            os.chown(content, -1, group)
        os.chmod(content, 0o2750)
        fsync_directory(content)
        name = candidate["fingerprint"] + "-" + job["lease_token"][:12]
        destination = versions / name
        current = root / "current"
        previous = os.readlink(current) if current.is_symlink() else None
        if current.exists() and not current.is_symlink():
            raise IntegrityError("The current publication pointer has an unexpected type")
        if previous and (
            not previous.startswith("versions/")
            or Path(previous).name != previous.removeprefix("versions/")
        ):
            raise IntegrityError("The previous publication pointer is outside the release")
        now = time.time()
        with transaction(self.db_path) as connection:
            Queue._owned(connection, job["id"], job["lease_token"], now)
            connection.execute(
                "UPDATE releases SET state='PUBLISHING' WHERE id=?", (job["release_id"],)
            )
            connection.execute(
                "UPDATE job_attempts SET publishing_at=? WHERE lease_token=?",
                (now, job["lease_token"]),
            )
            connection.execute(
                "INSERT INTO iso_publications (release_id,fingerprint,job_id,lease_token,directory_name,previous_directory,state,verified_at) "
                "VALUES (?,?,?,?,?,?,'prepared',?) ON CONFLICT(release_id,fingerprint) DO UPDATE SET "
                "job_id=excluded.job_id,lease_token=excluded.lease_token,directory_name=excluded.directory_name,"
                "previous_directory=excluded.previous_directory,state='prepared',verified_at=excluded.verified_at "
                "WHERE iso_publications.state IN ('abandoned','committed')",
                (
                    job["release_id"],
                    candidate["fingerprint"],
                    job["id"],
                    job["lease_token"],
                    name,
                    previous,
                    verified_at,
                ),
            )
            publication = dict(
                connection.execute(
                    "SELECT * FROM iso_publications WHERE release_id=? AND fingerprint=?",
                    (job["release_id"], candidate["fingerprint"]),
                ).fetchone()
            )
            if (
                publication["lease_token"] != job["lease_token"]
                or publication["state"] != "prepared"
            ):
                raise LeaseLost("Another attempt owns the publication record")
        os.rename(content, destination)
        fsync_directory(versions)
        with transaction(self.db_path) as connection:
            Queue._owned(connection, job["id"], job["lease_token"], time.time())
            observed_pointer = os.readlink(current) if current.is_symlink() else None
            if observed_pointer != previous:
                raise LeaseLost("The current publication pointer changed before compare-and-set")
            temporary = root / (".current-" + job["lease_token"])
            os.symlink("versions/" + name, temporary)
            os.replace(temporary, current)
            fsync_directory(root)
            self._finish(connection, publication, candidate, now=time.time())
        return {
            "release_id": job["release_id"],
            "fingerprint": candidate["fingerprint"],
            "published": True,
        }

    def reconcile_prepared(self, heartbeat=lambda: None) -> list[dict]:
        with connect(self.db_path, readonly=True) as connection:
            records = [
                dict(row)
                for row in connection.execute(
                    "SELECT * FROM iso_publications WHERE state='prepared'"
                )
            ]
        results = []
        for publication in records:
            with exclusive_lock(self.settings.lock_root / (publication["release_id"] + ".lock")):
                results.append(self._reconcile_one(publication, heartbeat))
        return results

    def _reconcile_one(self, publication: dict, heartbeat) -> dict:
        if not re.fullmatch(r"[0-9a-f]{64}-[0-9a-f]{12}", publication["directory_name"]):
            raise IntegrityError("Invalid publication generation")
        root = self.release_root(publication["release_id"])
        current = root / "current"
        target = "versions/" + publication["directory_name"]
        if current.is_symlink() and os.readlink(current) == target:
            with connect(self.db_path, readonly=True) as connection:
                row = connection.execute(
                    "SELECT c.*,r.distribution,r.version,r.variant FROM iso_candidates c "
                    "JOIN releases r ON r.id=c.release_id WHERE c.release_id=? AND c.fingerprint=?",
                    (publication["release_id"], publication["fingerprint"]),
                ).fetchone()
                candidate = dict(row)
            try:
                verify_content(
                    candidate,
                    root / target,
                    self.settings,
                    candidate["distribution"],
                    heartbeat,
                    metadata=True,
                )
            except (IntegrityError, OSError):
                return self._withdraw_invalid(publication, root, heartbeat)
            with transaction(self.db_path) as connection:
                owner = connection.execute(
                    "SELECT * FROM jobs WHERE id=?", (publication["job_id"],)
                ).fetchone()
                latest = connection.execute(
                    "SELECT lease_token FROM job_attempts WHERE job_id=? ORDER BY id DESC LIMIT 1",
                    (publication["job_id"],),
                ).fetchone()
                if latest is None or latest[0] != publication["lease_token"]:
                    raise LeaseLost("A newer lease prevents publication reconciliation")
                if current.is_symlink() and os.readlink(current) == target:
                    self._finish(connection, publication, candidate, now=time.time())
                    return {
                        "release_id": publication["release_id"],
                        "action": "committed_verified_pointer",
                    }
        else:
            with transaction(self.db_path) as connection:
                connection.execute(
                    "UPDATE iso_publications SET state='abandoned' WHERE id=? AND state='prepared'",
                    (publication["id"],),
                )
            return {
                "release_id": publication["release_id"],
                "action": "abandoned_unswitched_candidate",
            }

    def _withdraw_invalid(self, publication: dict, root: Path, heartbeat) -> dict:
        previous = publication["previous_directory"]
        restored = False
        if previous and re.fullmatch(r"versions/[0-9a-f]{64}-[0-9a-f]{12}", previous):
            with connect(self.db_path, readonly=True) as connection:
                old = connection.execute(
                    "SELECT p.*,c.manifest,c.signature,c.signature_name,c.filename,c.sha256,c.declared_bytes,"
                    "r.distribution,r.version,r.variant FROM iso_publications p "
                    "JOIN iso_candidates c ON c.release_id=p.release_id AND c.fingerprint=p.fingerprint "
                    "JOIN releases r ON r.id=p.release_id WHERE p.release_id=? AND p.directory_name=? AND p.state='committed'",
                    (publication["release_id"], previous.removeprefix("versions/")),
                ).fetchone()
            if old:
                try:
                    verify_content(
                        dict(old),
                        root / previous,
                        self.settings,
                        old["distribution"],
                        heartbeat,
                        metadata=True,
                    )
                    temporary = root / (".restore-" + publication["lease_token"])
                    os.symlink(previous, temporary)
                    os.replace(temporary, root / "current")
                    restored = True
                except (IntegrityError, OSError):
                    pass
        if not restored:
            (root / "current").unlink(missing_ok=True)
        fsync_directory(root if root.is_dir() else self.settings.published_root)
        with transaction(self.db_path) as connection:
            connection.execute(
                "UPDATE iso_publications SET state='abandoned' WHERE id=?", (publication["id"],)
            )
            row = connection.execute(
                "SELECT * FROM jobs WHERE id=?", (publication["job_id"],)
            ).fetchone()
            if row["state"] == "running" and row["lease_token"] == publication["lease_token"]:
                Queue._failure(connection, row, "publication_integrity_failed", time.time())
            elif row["state"] == "succeeded":
                connection.execute(
                    "UPDATE jobs SET state='superseded',finished_at=?,last_error='publication_missing' WHERE id=?",
                    (time.time(), row["id"]),
                )
            if restored:
                self._project(connection, dict(old), dict(old), now=old["published_at"])
                connection.execute(
                    "UPDATE releases SET state='FAILED',warning_code='publication_missing' WHERE id=?",
                    (publication["release_id"],),
                )
            if not restored:
                connection.execute(
                    "UPDATE releases SET state='FAILED',warning_code='publication_missing',download_url=NULL,"
                    "checksum_url=NULL,signature_url=NULL,published_fingerprint=NULL,published_at=NULL,verified_at=NULL,bytes=NULL WHERE id=?",
                    (publication["release_id"],),
                )
        return {
            "release_id": publication["release_id"],
            "action": "restored_previous" if restored else "withdrew_invalid_pointer",
        }

    def reconcile_current(self) -> list[dict]:
        with connect(self.db_path, readonly=True) as connection:
            rows = [
                dict(row)
                for row in connection.execute(
                    "SELECT p.* FROM iso_publications p JOIN releases r "
                    "ON r.id=p.release_id AND r.published_fingerprint=p.fingerprint WHERE p.state='committed'"
                )
            ]
        results = []
        for publication in rows:
            with exclusive_lock(self.settings.lock_root / (publication["release_id"] + ".lock")):
                root = self.release_root(publication["release_id"])
                with connect(self.db_path, readonly=True) as connection:
                    item = dict(
                        connection.execute(
                            "SELECT c.*,r.distribution,r.version,r.variant FROM iso_candidates c "
                            "JOIN releases r ON r.id=c.release_id WHERE c.release_id=? AND c.fingerprint=?",
                            (publication["release_id"], publication["fingerprint"]),
                        ).fetchone()
                    )
                try:
                    target = "versions/" + publication["directory_name"]
                    if (
                        not (root / "current").is_symlink()
                        or os.readlink(root / "current") != target
                    ):
                        raise IntegrityError("Published pointer differs from durable state")
                    verify_content(
                        item,
                        root / target,
                        self.settings,
                        item["distribution"],
                        lambda: None,
                        metadata=True,
                    )
                    results.append(
                        {"release_id": publication["release_id"], "action": "verified_current"}
                    )
                except (IntegrityError, OSError):
                    results.append(self._withdraw_invalid(publication, root, lambda: None))
        return results

    def prune(self) -> int:
        """Retain current and its rollback generation; prune older known generations after the grace period."""
        with connect(self.db_path, readonly=True) as connection:
            rows = [dict(row) for row in connection.execute("SELECT * FROM iso_publications")]
        protected = set()
        for row in rows:
            root = self.release_root(row["release_id"])
            current = root / "current"
            if current.is_symlink():
                target = os.readlink(current)
                protected.add((row["release_id"], target.removeprefix("versions/")))
                if target == "versions/" + row["directory_name"] and row["previous_directory"]:
                    protected.add(
                        (row["release_id"], row["previous_directory"].removeprefix("versions/"))
                    )
            if row["state"] == "prepared":
                protected.add((row["release_id"], row["directory_name"]))
        pruned = 0
        for row in rows:
            if (row["release_id"], row["directory_name"]) in protected or (
                row["published_at"] or row["verified_at"]
            ) > time.time() - self.settings.rollback_retention_seconds:
                continue
            path = self.release_root(row["release_id"]) / "versions" / row["directory_name"]
            if not path.exists():
                continue
            if (
                not re.fullmatch(r"[0-9a-f]{64}-[0-9a-f]{12}", path.name)
                or path.is_symlink()
                or path.resolve() != path.absolute()
            ):
                raise IntegrityError("Unsafe generation path for retention")
            if any(child.is_symlink() or not child.is_file() for child in path.iterdir()):
                raise IntegrityError("Unexpected generation contents for retention")
            shutil.rmtree(path)
            with transaction(self.db_path) as connection:
                connection.execute(
                    "UPDATE iso_publications SET state='abandoned' WHERE id=?", (row["id"],)
                )
            pruned += 1
        known = {(row["release_id"], row["directory_name"]) for row in rows}
        for release_id in {row["release_id"] for row in rows}:
            versions = self.release_root(release_id) / "versions"
            if not versions.exists():
                continue
            if versions.is_symlink() or versions.resolve() != versions.absolute():
                raise IntegrityError("Unsafe versions directory for retention")
            for path in versions.iterdir():
                identity = (release_id, path.name)
                if (
                    identity in known
                    or identity in protected
                    or not re.fullmatch(r"[0-9a-f]{64}-[0-9a-f]{12}", path.name)
                ):
                    continue
                if path.is_symlink() or not path.is_dir():
                    raise IntegrityError("Unsafe orphan generation")
                if path.stat().st_mtime > time.time() - self.settings.rollback_retention_seconds:
                    continue
                with connect(self.db_path, readonly=True) as connection:
                    item = connection.execute(
                        "SELECT filename,signature_name FROM iso_candidates WHERE release_id=? AND fingerprint=?",
                        (release_id, path.name[:64]),
                    ).fetchone()
                if not item:
                    continue
                if {child.name for child in path.iterdir()} != {
                    item["filename"],
                    "SHA256SUMS",
                    item["signature_name"],
                } or any(child.is_symlink() or not child.is_file() for child in path.iterdir()):
                    raise IntegrityError("Unexpected orphan generation contents")
                shutil.rmtree(path)
                pruned += 1
        return pruned
