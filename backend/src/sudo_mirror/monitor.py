"""Alert rules consume observed evidence; collectors run only when invoked."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
import shutil
import subprocess

from .alerts import AlertStore, STORAGE_LABELS
from .database import check_schema, connect
from .timestamps import timestamp


@dataclass(frozen=True)
class StorageThresholds:
    min_free_bytes: int = 2 * 1024 ** 3
    min_free_ratio: float = 0.10

    def __post_init__(self) -> None:
        if self.min_free_bytes < 0 or not 0 <= self.min_free_ratio <= 1:
            raise ValueError("Storage thresholds must be nonnegative and ratio must be between zero and one")


class Monitor:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.alerts = AlertStore(db_path)

    def service(self, unit: str, available: bool | None, *, observed_at: float | None = None,
                provenance: str = "runtime") -> int | None:
        if available is not None and type(available) is not bool:
            raise ValueError("Service availability must be true, false or unknown")
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,120}\.service", unit):
            raise ValueError("Use an explicit systemd service unit")
        return self.alerts.observe(code="service_unavailable", subject=unit, severity="critical",
                                   outcome="unknown" if available is None else "healthy" if available else "unhealthy",
                                   provenance=provenance, observed_at=observed_at,
                                   data={"available": available})

    def storage(self, *, total_bytes: int | None, free_bytes: int | None,
                thresholds: StorageThresholds = StorageThresholds(),
                observed_at: float | None = None, provenance: str = "runtime", subject: str = "mirror-storage") -> int | None:
        if subject not in STORAGE_LABELS:
            raise ValueError("Use a fixed public storage identity")
        if total_bytes is None or free_bytes is None:
            if total_bytes is not None or free_bytes is not None:
                raise ValueError("Storage measurement must be wholly known or wholly unknown")
            outcome, severity = "unknown", "warning"
        else:
            if type(total_bytes) is not int or type(free_bytes) is not int or total_bytes <= 0 or not 0 <= free_bytes <= total_bytes:
                raise ValueError("Invalid filesystem space measurement")
            ratio = free_bytes / total_bytes
            low = free_bytes < thresholds.min_free_bytes or ratio < thresholds.min_free_ratio
            outcome = "unhealthy" if low else "healthy"
            severity = "critical" if free_bytes < thresholds.min_free_bytes else "warning"
        return self.alerts.observe(
            code="disk_low", subject=subject, outcome=outcome, severity=severity,
            observed_at=observed_at, provenance=provenance,
            data={"total_bytes": total_bytes, "free_bytes": free_bytes,
                  "min_free_bytes": thresholds.min_free_bytes, "min_free_ratio": thresholds.min_free_ratio},
        )

    def synchronization(self, *, observed_at: float | None = None) -> int:
        stamp = timestamp(observed_at)
        with connect(self.db_path, readonly=True) as connection:
            connection.execute("BEGIN")
            check_schema(connection)
            releases = [dict(row) for row in connection.execute("SELECT * FROM releases")]
            jobs = {}
            for release in releases:
                row = connection.execute(
                    "SELECT * FROM jobs WHERE release_id = ? ORDER BY "
                    "(state IN ('running', 'retry_wait', 'queued')) DESC, "
                    "(fingerprint = ?) DESC, id DESC LIMIT 1",
                    (release["id"], release["observed_fingerprint"]),
                ).fetchone()
                if row is not None:
                    jobs[release["id"]] = dict(row)
        evaluated = 0
        for release in releases:
            job = jobs.get(release["id"])
            provenance = "fixture" if release["provenance"] == "fixture" else "runtime"
            observed = release["observed_fingerprint"]
            published = release["published_fingerprint"]
            verified_publication = (
                release["state"] == "UP_TO_DATE" and observed is not None and observed == published
                and release["verified_at"] is not None and release["published_at"] is not None
                and release["published_at"] >= release["verified_at"]
            )
            if verified_publication:
                outcome, severity = "healthy", "warning"
            elif job and job["state"] in ("failed", "retry_wait"):
                outcome, severity = "unhealthy", "critical" if job["state"] == "failed" else "warning"
            else:
                outcome, severity = "unknown", "warning"
            self.alerts.observe(code="synchronization_failed", subject=release["id"], release_id=release["id"],
                                outcome=outcome, severity=severity, provenance=provenance, observed_at=stamp,
                                data={"job_state": job["state"] if job else None})
            enabled = bool(release["transfer_enabled"])
            pending = enabled and observed is not None and observed != published and release["detected_at"] is not None
            delayed = pending and stamp - release["detected_at"] >= 4 * 3600
            self.alerts.observe(code="publication_delayed", subject=release["id"], release_id=release["id"],
                                outcome="unhealthy" if delayed else "healthy" if verified_publication or not enabled else "unknown",
                                severity="warning", provenance=provenance, observed_at=stamp, data={"transfer_enabled": enabled})
            missed = release["consecutive_check_failures"]
            checked = release["last_successful_check"]
            check_age = stamp - checked if checked is not None else None
            overdue = check_age is not None and check_age >= 2 * 3600
            self.alerts.observe(code="upstream_check_failed", subject=release["id"], release_id=release["id"],
                                outcome="unhealthy" if missed >= 2 or overdue else "healthy" if missed == 0 and check_age is not None and check_age >= 0 else "unknown",
                                severity="warning", provenance=provenance, observed_at=stamp,
                                data={"consecutive_check_failures": missed, "seconds_since_successful_check": check_age})
            evaluated += 3
        return evaluated

    def collect_once(self, *, services: tuple[str, ...] = (), disk_path: Path | None = None,
                     thresholds: StorageThresholds = StorageThresholds(), system_disk_path: Path | None = None,
                     apt_disk_path: Path | None = None, system_thresholds: StorageThresholds = StorageThresholds(),
                     apt_thresholds: StorageThresholds = StorageThresholds()) -> dict:
        stamp = timestamp()
        collected = {}
        for unit in services:
            if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,120}\.service", unit):
                raise ValueError("Use explicit systemd service units")
            available = None
            try:
                result = subprocess.run(["systemctl", "show", "--property=LoadState,ActiveState", "--", unit],
                                        capture_output=True, text=True, timeout=10, check=False)
                values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
                if result.returncode == 0 and values.get("LoadState") == "loaded":
                    state = values.get("ActiveState")
                    if state in ("active", "inactive", "failed"):
                        available = state == "active"
            except (OSError, subprocess.TimeoutExpired):
                pass
            self.service(unit, available, observed_at=stamp)
            collected[unit] = "unknown" if available is None else "available" if available else "unavailable"
        for path, subject, limits, label in ((disk_path, "mirror-storage", thresholds, "storage"),
                                            (system_disk_path, "system-storage", system_thresholds, "system-storage"),
                                            (apt_disk_path, "apt-cache", apt_thresholds, "apt-cache")):
            if path is None:
                continue
            try:
                usage = shutil.disk_usage(path)
                total, free = usage.total, usage.free
            except OSError:
                total, free = None, None
            self.storage(total_bytes=total, free_bytes=free, thresholds=limits, observed_at=stamp, subject=subject)
            collected[label] = "observed" if total is not None else "unknown"
        return {"collected": collected, "synchronization_rules_evaluated": self.synchronization(observed_at=stamp)}


def storage_snapshot(connection, *, now: float, max_age: float = 180) -> tuple[int | None, int | None]:
    row = connection.execute(
        "SELECT outcome, observed_at, data FROM monitor_observations "
        "WHERE code = 'disk_low' AND subject = 'mirror-storage' AND provenance = 'runtime'"
    ).fetchone()
    if row is None or row["outcome"] == "unknown" or not 0 <= now - row["observed_at"] <= max_age:
        return None, None
    try:
        data = json.loads(row["data"])
        total, free = data["total_bytes"], data["free_bytes"]
        if type(total) is not int or type(free) is not int or total <= 0 or not 0 <= free <= total:
            return None, None
        return total, free
    except (TypeError, ValueError, KeyError):
        return None, None
