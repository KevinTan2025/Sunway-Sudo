import os
from pathlib import Path
import shutil
import re
import time
import traceback

from ..database import connect, transaction
from ..queue import LeaseLost, Queue
from .config import IsoSettings
from .locks import LockBusy, exclusive_lock
from .publication import Publisher, verify_content
from .trust import IntegrityError, verify_signature
from .tunasync import TunasyncExecutor, TransferError


class CapacityError(RuntimeError):
    pass


def tree_bytes(directory: Path) -> int:
    size = 0
    for path in directory.rglob("*"):
        if path.is_symlink():
            target = os.readlink(path)
            if (
                path.name == "latest"
                and path.parent.name == "logs"
                and re.fullmatch(
                    r"iso_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}_[0-9]{2}\.log(?:\.fail)?",
                    target,
                )
                and (path.parent / target).is_file()
                and not (path.parent / target).is_symlink()
            ):
                continue
            raise IntegrityError("Staging contains an unexpected symbolic link")
        if path.is_file():
            size += path.stat().st_size
    return size


class IsoWorker:
    def __init__(self, db_path: Path, settings: IsoSettings):
        self.db_path, self.settings = Path(db_path), settings
        self.queue = Queue(db_path)
        self.publisher = Publisher(db_path, settings)

    def _paths(self):
        roots = (self.settings.staging_root, self.settings.published_root, self.settings.lock_root)
        if any(left != right and left.is_relative_to(right) for left in roots for right in roots):
            raise IntegrityError("ISO runtime directories must not contain one another")
        for path in roots:
            if not path.is_absolute() or path.is_symlink() or path.resolve() != path.absolute():
                raise IntegrityError("ISO runtime directories must be direct absolute paths")
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.settings.staging_root.stat().st_dev != self.settings.published_root.stat().st_dev:
            raise IntegrityError("Staging and published directories are on different filesystems")

    def reconcile(self) -> dict:
        self._paths()
        try:
            with exclusive_lock(self.settings.lock_root / "global.lock"):
                publications = self.publisher.reconcile_prepared()
                publications += self.publisher.reconcile_current()
                recovered = self.queue.recover_expired()
                cleaned = self._cleanup()
                pruned = self.publisher.prune()
                return {
                    "status": "completed",
                    "publications": publications,
                    "expired_leases": recovered,
                    "staging_bytes": tree_bytes(self.settings.staging_root),
                    "cleaned_attempts": cleaned,
                    "pruned_generations": pruned,
                }
        except LockBusy:
            return {"status": "deferred", "reason": "execution_lock_busy"}

    def _cleanup(self) -> int:
        # Only known finished attempts beneath the validated staging root are
        # eligible; retain private diagnostics for seven days, never public data.
        cleaned = 0
        with connect(self.db_path, readonly=True) as connection:
            rows = connection.execute(
                "SELECT a.*,j.state FROM job_attempts a JOIN jobs j ON j.id=a.job_id WHERE a.finished_at IS NOT NULL"
            ).fetchall()
        for row in rows:
            if not re.fullmatch(r"[0-9a-f]{32}", row["lease_token"]):
                raise IntegrityError("Invalid attempt identity")
            directory = self.settings.staging_root / f"{row['job_id']}-{row['lease_token']}"
            if not directory.exists():
                continue
            if (
                directory.is_symlink()
                or directory.resolve().parent != self.settings.staging_root.resolve()
            ):
                raise IntegrityError("Attempt directory escaped staging")
            tree_bytes(directory)
            content = directory / "content"
            if content.exists():
                shutil.rmtree(content)
                cleaned += 1
            if row["finished_at"] < time.time() - 7 * 86400:
                shutil.rmtree(directory)
        return cleaned

    def once(self) -> dict:
        self._paths()
        try:
            with exclusive_lock(self.settings.lock_root / "global.lock") as global_lock:
                self.publisher.reconcile_prepared()
                self.queue.recover_expired()
                self._cleanup()
                self.publisher.prune()
                job = self.queue.claim("iso-worker", lease_seconds=self.settings.lease_seconds)
                if job is None:
                    return {"status": "idle"}
                try:
                    with exclusive_lock(
                        self.settings.lock_root / (job["release_id"] + ".lock")
                    ) as release_lock:
                        return self._run(job, (global_lock, release_lock))
                except Exception as error:
                    code = (
                        "insufficient_storage"
                        if isinstance(error, CapacityError)
                        else "integrity_failed"
                        if isinstance(error, IntegrityError)
                        else "lease_lost"
                        if isinstance(error, LeaseLost)
                        else "transfer_failed"
                    )
                    try:
                        self.queue.fail(job["id"], job["lease_token"], code)
                    except LeaseLost:
                        pass
                    directory = self.settings.staging_root / f"{job['id']}-{job['lease_token']}"
                    if directory.is_dir() and not directory.is_symlink():
                        with (directory / "failure.log").open("a", encoding="utf-8") as diagnostic:
                            diagnostic.write(traceback.format_exc())
                    return {
                        "status": "failed",
                        "job_id": job["id"],
                        "release_id": job["release_id"],
                        "reason": code,
                    }
        except LockBusy:
            return {"status": "busy"}

    def _run(self, job: dict, locks: tuple[int, ...]) -> dict:
        if job["release_id"] not in self.settings.enabled_transfers:
            raise TransferError("Transfer was not enabled for this release")
        with connect(self.db_path, readonly=True) as connection:
            row = connection.execute(
                "SELECT c.*,r.distribution,r.version,r.variant FROM iso_candidates c "
                "JOIN releases r ON r.id=c.release_id WHERE c.release_id=? AND c.fingerprint=?",
                (job["release_id"], job["fingerprint"]),
            ).fetchone()
        if row is None:
            raise IntegrityError("The queue entry has no verified candidate")
        candidate = dict(row)
        expected_provenance = "fixture" if self.settings.fixture else "upstream"
        if (
            candidate["provenance"] != expected_provenance
            or job["provenance"] != expected_provenance
        ):
            raise IntegrityError("Fixture and upstream transfer state must be isolated")
        verify_signature(
            candidate["manifest"],
            candidate["signature"],
            keyring=self.settings.keyrings[candidate["distribution"]],
            allowed_fingerprints=self.settings.fingerprints[candidate["distribution"]],
            gpgv_binary=self.settings.gpgv_binary,
        )
        expected = candidate["declared_bytes"]
        free = shutil.disk_usage(self.settings.staging_root).free
        if expected > self.settings.max_iso_bytes or free - expected < self.settings.min_free_bytes:
            raise CapacityError("The transfer would consume reserved filesystem space")
        if tree_bytes(self.settings.staging_root) + expected > self.settings.max_staging_bytes:
            raise CapacityError("The staging capacity budget would be exceeded")
        published_bytes = sum(
            path.stat().st_size
            for path in self.settings.published_root.rglob("*")
            if not path.is_symlink() and path.is_file()
        )
        if published_bytes + expected > self.settings.max_published_bytes:
            raise CapacityError(
                "The publication capacity budget would be exceeded without removing a retained version"
            )
        directory = self.settings.staging_root / f"{job['id']}-{job['lease_token']}"
        directory.mkdir(mode=0o700)
        next_heartbeat = 0.0

        def heartbeat(force=False):
            nonlocal next_heartbeat
            if force or time.monotonic() >= next_heartbeat:
                self.queue.heartbeat(
                    job["id"], job["lease_token"], lease_seconds=self.settings.lease_seconds
                )
                if (
                    shutil.disk_usage(self.settings.staging_root).free
                    < self.settings.min_free_bytes
                ):
                    raise CapacityError("Reserved filesystem space was reached during transfer")
                next_heartbeat = time.monotonic() + self.settings.heartbeat_seconds

        heartbeat(True)
        outcome = TunasyncExecutor(self.settings).transfer(
            candidate, directory, heartbeat=heartbeat, lock_descriptors=locks
        )
        transferred_at = time.time()
        with transaction(self.db_path) as connection:
            Queue._owned(connection, job["id"], job["lease_token"], transferred_at)
            connection.execute(
                "UPDATE releases SET state='VERIFYING' WHERE id=?", (job["release_id"],)
            )
            connection.execute(
                "UPDATE job_attempts SET transferred_at=?,engine=? WHERE lease_token=?",
                (transferred_at, outcome["engine"], job["lease_token"]),
            )
        content = directory / "content"
        verify_content(candidate, content, self.settings, candidate["distribution"], heartbeat)
        for name, data in (
            ("SHA256SUMS", candidate["manifest"]),
            (candidate["signature_name"], candidate["signature"]),
        ):
            path = content / name
            with path.open("xb") as target:
                target.write(data)
        heartbeat(True)
        verified_at = time.time()
        with transaction(self.db_path) as connection:
            Queue._owned(connection, job["id"], job["lease_token"], verified_at)
            connection.execute(
                "UPDATE job_attempts SET verified_at=? WHERE lease_token=?",
                (verified_at, job["lease_token"]),
            )
        result = self.publisher.publish(job, candidate, content, verified_at=verified_at)
        return {"status": "published", "job_id": job["id"], **result, "executor": outcome}
