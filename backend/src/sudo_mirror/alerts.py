"""Durable, deduplicated alert lifecycle and safe public projections."""

from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3

from .database import check_schema, connect, transaction
from .timestamps import timestamp, utc

MESSAGES = {
    "synchronization_failed": "Mirror synchronization requires attention.",
    "disk_low": "Available mirror storage is below its configured threshold.",
    "storage_unavailable": "A required storage mount is unavailable; check the storage mount before retrying work.",
    "upstream_check_failed": "The upstream metadata check requires attention.",
    "integrity_failed": "An integrity check failed; the candidate was not published.",
    "service_unavailable": "A monitored service is unavailable.",
    "publication_delayed": "An observed update has not been published within four hours.",
    "tls_certificate": "The HTTPS certificate or local TLS endpoint requires attention. Check certificate validity and automated renewal.",
}
SEVERITY = {"info": 0, "warning": 1, "critical": 2}
STORAGE_LABELS = {
    "mirror-storage": "ISO mirror storage",
    "system-storage": "System storage",
    "apt-cache": "APT cache storage",
}
FILTERS = {
    "all": "1 = 1",
    "open": "resolved_at IS NULL AND acknowledged_at IS NULL",
    "acknowledged": "resolved_at IS NULL AND acknowledged_at IS NOT NULL",
    "resolved": "resolved_at IS NOT NULL",
}


class AlertNotFound(LookupError):
    pass


class AlertResolved(ValueError):
    pass


def project(row: sqlite3.Row) -> dict:
    resolved = row["resolved_at"] is not None
    acknowledged = row["acknowledged_at"] is not None
    message = MESSAGES.get(row["code"], "An operational condition requires attention.")
    if row["code"] == "service_unavailable" and re.fullmatch(
        r"[a-zA-Z0-9_.@-]{1,128}", row["subject"]
    ):
        message = f"The monitored service {row['subject']} is unavailable."
    if row["code"] == "disk_low" and row["subject"] in STORAGE_LABELS:
        message = f"{STORAGE_LABELS[row['subject']]} is below its configured free-space threshold."
    if row["code"] == "storage_unavailable" and row["subject"] in STORAGE_LABELS:
        message = f"{STORAGE_LABELS[row['subject']]} is unavailable. Restore its required mount and verify storage before retrying work."
    if row["code"] == "tls_certificate" and row["severity"] == "warning":
        message = "The HTTPS certificate is within its configured expiry warning window. Check automated renewal before it expires."
    return {
        "id": row["id"],
        "fingerprint": row["fingerprint"],
        "severity": row["severity"],
        "code": row["code"],
        "release_id": row["release_id"],
        "message": message,
        "first_seen": utc(row["first_seen"]),
        "last_seen": utc(row["last_seen"]),
        "resolved": resolved,
        "resolved_at": utc(row["resolved_at"]),
        "state": "resolved" if resolved else "acknowledged" if acknowledged else "open",
        "acknowledged": acknowledged,
        "acknowledged_at": utc(row["acknowledged_at"]),
        "occurrences": row["occurrences"],
        "reopened_count": row["reopened_count"],
        "provenance": row["provenance"],
    }


def list_public(
    connection: sqlite3.Connection, *, state: str = "all", limit: int = 100
) -> list[dict]:
    if state not in FILTERS or not 1 <= limit <= 500:
        raise ValueError("Invalid alert filter or limit")
    return [
        project(row)
        for row in connection.execute(
            f"SELECT * FROM alerts WHERE {FILTERS[state]} ORDER BY last_seen DESC, id DESC LIMIT ?",
            (limit,),
        )
    ]


class AlertStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)

    @staticmethod
    def fingerprint(code: str, subject: str, release_id: str | None, provenance: str) -> str:
        return sha256("\0".join((code, subject, release_id or "", provenance)).encode()).hexdigest()

    def observe(
        self,
        *,
        code: str,
        subject: str,
        outcome: str,
        severity: str = "warning",
        release_id: str | None = None,
        provenance: str = "runtime",
        observed_at: float | None = None,
        data: dict | None = None,
    ) -> int | None:
        if code not in MESSAGES or severity not in SEVERITY:
            raise ValueError("Unsupported alert rule")
        if not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,128}", subject):
            raise ValueError("Use a symbolic monitor subject, not an address or path")
        if outcome not in ("healthy", "unhealthy", "unknown") or provenance not in (
            "runtime",
            "fixture",
            "unobserved",
        ):
            raise ValueError("Invalid observation outcome or provenance")
        stamp = timestamp(observed_at)
        fingerprint = self.fingerprint(code, subject, release_id, provenance)
        serialized = json.dumps(data, allow_nan=False) if data is not None else None
        with transaction(self.db_path) as connection:
            check_schema(connection)
            prior = connection.execute(
                "SELECT observed_at FROM monitor_observations WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
            alert = connection.execute(
                "SELECT * FROM alerts WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
            if prior and stamp <= prior["observed_at"]:
                return alert["id"] if alert else None
            connection.execute(
                "INSERT INTO monitor_observations (fingerprint, code, subject, release_id, outcome, observed_at, provenance, data) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(fingerprint) DO UPDATE SET "
                "outcome=excluded.outcome, observed_at=excluded.observed_at, data=excluded.data",
                (fingerprint, code, subject, release_id, outcome, stamp, provenance, serialized),
            )
            if outcome == "unknown":
                return alert["id"] if alert else None
            if outcome == "healthy":
                if alert and alert["resolved_at"] is None:
                    connection.execute(
                        "UPDATE alerts SET resolved_at = ? WHERE id = ?", (stamp, alert["id"])
                    )
                    self._event(connection, alert["id"], "resolved", stamp)
                return alert["id"] if alert else None
            if alert is None:
                cursor = connection.execute(
                    "INSERT INTO alerts (fingerprint, severity, code, release_id, first_seen, last_seen, subject, provenance) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (fingerprint, severity, code, release_id, stamp, stamp, subject, provenance),
                )
                self._event(connection, cursor.lastrowid, "raised", stamp)
                return cursor.lastrowid
            reopened = alert["resolved_at"] is not None
            escalated = SEVERITY[severity] > SEVERITY[alert["severity"]]
            connection.execute(
                "UPDATE alerts SET severity = ?, last_seen = ?, resolved_at = NULL, occurrences = occurrences + 1, "
                "reopened_count = reopened_count + ?, acknowledged_at = ?, acknowledged_by = ? WHERE id = ?",
                (
                    severity,
                    stamp,
                    int(reopened),
                    None if reopened or escalated else alert["acknowledged_at"],
                    None if reopened or escalated else alert["acknowledged_by"],
                    alert["id"],
                ),
            )
            if reopened or escalated:
                self._event(connection, alert["id"], "reopened" if reopened else "escalated", stamp)
            return alert["id"]

    @staticmethod
    def _event(
        connection: sqlite3.Connection,
        alert_id: int,
        event: str,
        stamp: float,
        actor: str | None = None,
    ) -> None:
        connection.execute(
            "INSERT INTO alert_events (alert_id, event, occurred_at, actor) VALUES (?, ?, ?, ?)",
            (alert_id, event, stamp, actor),
        )

    def acknowledge(self, alert_id: int, *, actor: str, now: float | None = None) -> dict:
        if not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,128}", actor):
            raise ValueError("Invalid acknowledgement identity")
        stamp = timestamp(now)
        with transaction(self.db_path) as connection:
            check_schema(connection)
            alert = connection.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if alert is None:
                raise AlertNotFound("Alert does not exist")
            if alert["resolved_at"] is not None:
                raise AlertResolved("Recovered alerts do not need acknowledgement")
            if stamp < alert["last_seen"]:
                raise ValueError("Acknowledgement predates the alert observation")
            if alert["acknowledged_at"] is None:
                connection.execute(
                    "UPDATE alerts SET acknowledged_at = ?, acknowledged_by = ? WHERE id = ?",
                    (stamp, actor, alert_id),
                )
                self._event(connection, alert_id, "acknowledged", stamp, actor)
            return project(
                connection.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            )

    def public_list(
        self, *, state: str = "all", limit: int = 100, now: float | None = None
    ) -> dict:
        with connect(self.db_path, readonly=True) as connection:
            connection.execute("BEGIN")
            check_schema(connection)
            return {
                "generated_at": utc(timestamp(now)),
                "alerts": list_public(connection, state=state, limit=limit),
                "counts": {
                    name: connection.execute(
                        f"SELECT COUNT(*) FROM alerts WHERE {condition}"
                    ).fetchone()[0]
                    for name, condition in FILTERS.items()
                    if name != "all"
                },
            }
