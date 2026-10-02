"""Persistent work scheduling with transactional claims and fenced leases."""

from dataclasses import dataclass
import math
from pathlib import Path
import re
import sqlite3
import time
from uuid import uuid4

from .database import check_schema, connect, transaction

RETRY_DELAYS = (5 * 60, 15 * 60, 60 * 60, 180 * 60)


class LeaseLost(RuntimeError):
    """The worker no longer owns a live lease and must stop its work."""


@dataclass(frozen=True)
class EnqueueResult:
    job_id: int | None
    disposition: str


def _time(value: float | None) -> float:
    result = time.time() if value is None else value
    if not math.isfinite(result):
        raise ValueError("Time must be finite")
    return result


class Queue:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)

    @staticmethod
    def _insert(
        connection: sqlite3.Connection,
        release_id: str,
        fingerprint: str,
        provenance: str,
        now: float,
    ) -> int:
        cursor = connection.execute(
            "INSERT INTO jobs (release_id, fingerprint, provenance, state, queued_at, available_at) "
            "VALUES (?, ?, ?, 'queued', ?, ?)",
            (release_id, fingerprint, provenance, now, now),
        )
        connection.execute(
            "UPDATE releases SET state = 'UPDATE_PENDING', queued_at = ?, provenance = ?, "
            "warning_code = NULL WHERE id = ?",
            (now, provenance, release_id),
        )
        return cursor.lastrowid

    @staticmethod
    def _restore(connection: sqlite3.Connection, row: sqlite3.Row, now: float) -> int:
        connection.execute(
            "UPDATE jobs SET state = 'queued', available_at = ?, queued_at = ?, finished_at = NULL, attempts = 0, last_error = NULL "
            "WHERE id = ?",
            (now, now, row["id"]),
        )
        connection.execute(
            "UPDATE releases SET state = 'UPDATE_PENDING', queued_at = ?, provenance = ?, "
            "warning_code = NULL WHERE id = ?",
            (now, row["provenance"], row["release_id"]),
        )
        return row["id"]

    def enqueue(
        self, release_id: str, fingerprint: str, *, provenance: str, now: float | None = None
    ) -> EnqueueResult:
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ValueError("Fingerprint must be a lowercase SHA-256 digest")
        if provenance not in ("fixture", "upstream"):
            raise ValueError("Provenance must explicitly identify fixture or upstream work")
        stamp = _time(now)
        with transaction(self.db_path) as connection:
            return self._enqueue(connection, release_id, fingerprint, provenance, stamp)

    @staticmethod
    def _enqueue(
        connection, release_id: str, fingerprint: str, provenance: str, stamp: float
    ) -> EnqueueResult:
        check_schema(connection)
        release = connection.execute(
            "SELECT id FROM releases WHERE id = ?", (release_id,)
        ).fetchone()
        if release is None:
            raise ValueError("Unknown release")
        connection.execute("UPDATE releases SET transfer_enabled=1 WHERE id=?", (release_id,))
        existing = connection.execute(
            "SELECT * FROM jobs WHERE release_id = ? AND fingerprint = ?",
            (release_id, fingerprint),
        ).fetchone()
        active = connection.execute(
            "SELECT * FROM jobs WHERE release_id = ? AND state IN ('queued', 'running', 'retry_wait')",
            (release_id,),
        ).fetchone()
        connection.execute(
            "UPDATE releases SET detected_at = ?, observed_fingerprint = ? "
            "WHERE id = ? AND (observed_fingerprint IS NULL OR observed_fingerprint != ?)",
            (stamp, fingerprint, release_id, fingerprint),
        )
        if active and active["state"] == "running":
            if active["fingerprint"] == fingerprint:
                connection.execute(
                    "UPDATE releases SET resync_required = 0, pending_fingerprint = NULL, "
                    "pending_provenance = NULL WHERE id = ?",
                    (release_id,),
                )
                return EnqueueResult(existing["id"], "deduplicated")
            connection.execute(
                "UPDATE releases SET resync_required = 1, pending_fingerprint = ?, "
                "pending_provenance = ? WHERE id = ?",
                (fingerprint, provenance, release_id),
            )
            return EnqueueResult(None, "coalesced")
        if existing and existing["state"] not in ("superseded", "succeeded"):
            return EnqueueResult(existing["id"], "deduplicated")
        if active:
            connection.execute(
                "UPDATE jobs SET state = 'superseded', finished_at = ? WHERE id = ?",
                (stamp, active["id"]),
            )
        if existing:
            return EnqueueResult(Queue._restore(connection, existing, stamp), "requeued")
        job_id = Queue._insert(connection, release_id, fingerprint, provenance, stamp)
        return EnqueueResult(job_id, "queued")

    @staticmethod
    def _owned(connection: sqlite3.Connection, job_id: int, token: str, now: float) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM jobs WHERE id = ? AND state = 'running' AND lease_token = ? "
            "AND lease_expires_at > ?",
            (job_id, token, now),
        ).fetchone()
        if row is None:
            raise LeaseLost("Worker lease is missing, expired or replaced")
        return row

    @staticmethod
    def _followup(connection: sqlite3.Connection, release_id: str, now: float) -> None:
        release = connection.execute(
            "SELECT * FROM releases WHERE id = ?", (release_id,)
        ).fetchone()
        if not release["resync_required"]:
            return
        fingerprint = release["pending_fingerprint"]
        provenance = release["pending_provenance"]
        connection.execute(
            "UPDATE releases SET resync_required = 0, pending_fingerprint = NULL, pending_provenance = NULL "
            "WHERE id = ?",
            (release_id,),
        )
        existing = connection.execute(
            "SELECT * FROM jobs WHERE release_id = ? AND fingerprint = ?",
            (release_id, fingerprint),
        ).fetchone()
        if not existing:
            Queue._insert(connection, release_id, fingerprint, provenance, now)
        elif existing["state"] in ("superseded", "succeeded"):
            Queue._restore(connection, existing, now)
        elif existing["state"] == "failed":
            connection.execute(
                "UPDATE releases SET state='FAILED',warning_code='synchronization_failed' WHERE id=?",
                (release_id,),
            )

    @staticmethod
    def _failure(connection: sqlite3.Connection, row: sqlite3.Row, error: str, now: float) -> None:
        changed = connection.execute(
            "SELECT resync_required FROM releases WHERE id=?", (row["release_id"],)
        ).fetchone()[0]
        retry = row["attempts"] <= len(RETRY_DELAYS)
        state = "superseded" if changed else "retry_wait" if retry else "failed"
        available_at = now + RETRY_DELAYS[row["attempts"] - 1] if retry else now
        connection.execute(
            "UPDATE job_attempts SET finished_at = ?, outcome = 'failed', error_code = ? WHERE lease_token = ?",
            (now, error[:2000], row["lease_token"]),
        )
        connection.execute(
            "UPDATE jobs SET state = ?, available_at = ?, finished_at = ?, last_error = ?, "
            "lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, heartbeat_at = NULL WHERE id = ?",
            (state, available_at, None if retry and not changed else now, error[:2000], row["id"]),
        )
        connection.execute(
            "UPDATE releases SET state = ?, warning_code = ? WHERE id = ?",
            (
                "RETRY_SCHEDULED" if retry else "FAILED",
                "retry_scheduled" if retry else "synchronization_failed",
                row["release_id"],
            ),
        )
        if changed or not retry:
            Queue._followup(connection, row["release_id"], now)

    def retry(self, job_id: int, *, now: float | None = None) -> int:
        stamp = _time(now)
        with transaction(self.db_path) as connection:
            row = connection.execute(
                "SELECT * FROM jobs WHERE id=? AND state='failed'", (job_id,)
            ).fetchone()
            if row is None:
                raise ValueError("Only an exhausted failed job can be manually retried")
            release = connection.execute(
                "SELECT observed_fingerprint FROM releases WHERE id=?", (row["release_id"],)
            ).fetchone()
            if (
                release[0] != row["fingerprint"]
                or connection.execute(
                    "SELECT 1 FROM jobs WHERE release_id=? AND state IN ('queued','running','retry_wait')",
                    (row["release_id"],),
                ).fetchone()
            ):
                raise ValueError("Only the latest candidate without active work can be retried")
            connection.execute("UPDATE jobs SET attempts=0 WHERE id=?", (job_id,))
            return self._restore(connection, row, stamp)

    @staticmethod
    def _recover(connection: sqlite3.Connection, now: float) -> int:
        rows = connection.execute(
            "SELECT * FROM jobs WHERE state = 'running' AND lease_expires_at <= ?",
            (now,),
        ).fetchall()
        for row in rows:
            Queue._failure(connection, row, "lease_expired", now)
        return len(rows)

    def recover_expired(self, *, now: float | None = None) -> int:
        with transaction(self.db_path) as connection:
            check_schema(connection)
            return self._recover(connection, _time(now))

    def claim(
        self, worker_id: str, *, lease_seconds: int = 300, now: float | None = None
    ) -> dict | None:
        if not worker_id or len(worker_id) > 128 or not 1 <= lease_seconds <= 86400:
            raise ValueError("Provide a worker identity and a lease of 1 to 86400 seconds")
        stamp = _time(now)
        with transaction(self.db_path) as connection:
            check_schema(connection)
            self._recover(connection, stamp)
            if connection.execute("SELECT 1 FROM jobs WHERE state = 'running'").fetchone():
                return None
            row = connection.execute(
                "SELECT * FROM jobs WHERE state IN ('queued', 'retry_wait') AND available_at <= ? "
                "ORDER BY available_at, id LIMIT 1",
                (stamp,),
            ).fetchone()
            if row is None:
                return None
            token = uuid4().hex
            connection.execute(
                "UPDATE jobs SET state = 'running', started_at = ?, attempts = attempts + 1, "
                "lease_owner = ?, lease_token = ?, lease_expires_at = ?, heartbeat_at = ? WHERE id = ?",
                (stamp, worker_id, token, stamp + lease_seconds, stamp, row["id"]),
            )
            connection.execute(
                "INSERT INTO job_attempts (job_id, lease_token, started_at) VALUES (?, ?, ?)",
                (row["id"], token, stamp),
            )
            connection.execute(
                "UPDATE releases SET state = 'SYNCING', started_at = ?, warning_code = NULL WHERE id = ?",
                (stamp, row["release_id"]),
            )
            return dict(
                connection.execute("SELECT * FROM jobs WHERE id = ?", (row["id"],)).fetchone()
            )

    def heartbeat(
        self, job_id: int, token: str, *, lease_seconds: int = 300, now: float | None = None
    ) -> None:
        if not 1 <= lease_seconds <= 86400:
            raise ValueError("Lease must be 1 to 86400 seconds")
        stamp = _time(now)
        with transaction(self.db_path) as connection:
            self._owned(connection, job_id, token, stamp)
            connection.execute(
                "UPDATE jobs SET heartbeat_at = ?, lease_expires_at = ? WHERE id = ?",
                (stamp, stamp + lease_seconds, job_id),
            )

    def complete(self, job_id: int, token: str, *, now: float | None = None) -> None:
        """Finish scheduling work; this does not certify or publish mirror content."""
        stamp = _time(now)
        with transaction(self.db_path) as connection:
            row = self._owned(connection, job_id, token, stamp)
            connection.execute(
                "UPDATE job_attempts SET finished_at = ?, outcome = 'completed_unpublished' WHERE lease_token = ?",
                (stamp, token),
            )
            connection.execute(
                "UPDATE jobs SET state = 'succeeded', finished_at = ?, lease_owner = NULL, lease_token = NULL, "
                "lease_expires_at = NULL, heartbeat_at = NULL WHERE id = ?",
                (stamp, job_id),
            )
            connection.execute(
                "UPDATE releases SET state = 'unknown', warning_code = 'publication_unverified' WHERE id = ?",
                (row["release_id"],),
            )
            self._followup(connection, row["release_id"], stamp)

    def fail(self, job_id: int, token: str, error: str, *, now: float | None = None) -> None:
        if not error:
            raise ValueError("Record a failure reason")
        stamp = _time(now)
        with transaction(self.db_path) as connection:
            row = self._owned(connection, job_id, token, stamp)
            self._failure(connection, row, error, stamp)

    def list_jobs(self) -> list[dict]:
        with connect(self.db_path, readonly=True) as connection:
            check_schema(connection)
            return [dict(row) for row in connection.execute("SELECT * FROM jobs ORDER BY id")]
