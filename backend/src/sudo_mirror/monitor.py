"""Alert rules consume observed evidence; collectors run only when invoked."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import time

from .alerts import AlertStore, STORAGE_LABELS
from .database import check_schema, connect
from .timestamps import timestamp


def local_certificate_status(
    hostname: str,
    *,
    warning_days: int = 14,
    now: float | None = None,
    _context: ssl.SSLContext | None = None,
    _port: int = 443,
) -> dict:
    """Inspect the public certificate served on loopback; never open key files.

    The origin name is used only for SNI/hostname verification, never for DNS or
    selecting a destination. Underscored arguments support isolated TLS tests.
    """
    if (
        not isinstance(hostname, str)
        or len(hostname) > 253
        or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", hostname)
        or any(
            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
            for label in hostname.split(".")
        )
    ):
        raise ValueError("Use a valid configured HTTPS hostname")
    if type(warning_days) is not int or not 1 <= warning_days <= 90:
        raise ValueError("Certificate warning days must be between 1 and 90")
    stamp = timestamp(now)
    base = {"not_before": None, "expires_at": None, "warning_days": warning_days}
    try:
        # Construct explicitly so SSLKEYLOGFILE cannot enable key-material logs.
        context = _context or ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if _context is None:
            context.load_default_certs()
        if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("TLS verification must remain enabled")
    except (OSError, ValueError):
        return {
            **base,
            "outcome": "unknown",
            "severity": "warning",
            "reason": "trust_configuration_unavailable",
        }
    deadline = time.monotonic() + 3.0
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(max(0.001, deadline - time.monotonic()))
            connection.connect(("127.0.0.1", _port))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            connection.settimeout(remaining)
            with context.wrap_socket(connection, server_hostname=hostname) as secure:
                certificate = secure.getpeercert()
    except ssl.SSLCertVerificationError:
        return {
            **base,
            "outcome": "unhealthy",
            "severity": "critical",
            "reason": "certificate_rejected",
        }
    except (OSError, TimeoutError):
        return {
            **base,
            "outcome": "unhealthy",
            "severity": "critical",
            "reason": "local_tls_unavailable",
        }
    try:
        before = ssl.cert_time_to_seconds(certificate["notBefore"])
        expires = ssl.cert_time_to_seconds(certificate["notAfter"])
        if before >= expires:
            raise ValueError("Invalid certificate period")
    except (KeyError, TypeError, ValueError, OverflowError):
        return {
            **base,
            "outcome": "unknown",
            "severity": "warning",
            "reason": "certificate_dates_unavailable",
        }
    data = {**base, "not_before": before, "expires_at": expires}
    if stamp < before or stamp >= expires:
        return {
            **data,
            "outcome": "unhealthy",
            "severity": "critical",
            "reason": "certificate_outside_validity",
        }
    if expires - stamp <= warning_days * 86400:
        return {
            **data,
            "outcome": "unhealthy",
            "severity": "warning",
            "reason": "certificate_expiring",
        }
    return {**data, "outcome": "healthy", "severity": "warning", "reason": "certificate_valid"}


def required_mount_usage(path: Path) -> tuple[int, int]:
    """Read the exact mounted directory, never its fallback parent filesystem."""
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_mount():
        raise OSError("Required mount is unavailable")
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        identity = os.fstat(descriptor)
        usage = os.fstatvfs(descriptor)
        current = path.stat()
        if (
            not path.is_mount()
            or path.resolve(strict=True) != path
            or (identity.st_dev, identity.st_ino) != (current.st_dev, current.st_ino)
        ):
            raise OSError("Required mount changed during observation")
        return usage.f_blocks * usage.f_frsize, usage.f_bavail * usage.f_frsize
    finally:
        os.close(descriptor)


@dataclass(frozen=True)
class StorageThresholds:
    min_free_bytes: int = 2 * 1024**3
    min_free_ratio: float = 0.10

    def __post_init__(self) -> None:
        if self.min_free_bytes < 0 or not 0 <= self.min_free_ratio <= 1:
            raise ValueError(
                "Storage thresholds must be nonnegative and ratio must be between zero and one"
            )


class Monitor:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.alerts = AlertStore(db_path)

    def service(
        self,
        unit: str,
        available: bool | None,
        *,
        observed_at: float | None = None,
        provenance: str = "runtime",
    ) -> int | None:
        if available is not None and type(available) is not bool:
            raise ValueError("Service availability must be true, false or unknown")
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,120}\.service", unit):
            raise ValueError("Use an explicit systemd service unit")
        return self.alerts.observe(
            code="service_unavailable",
            subject=unit,
            severity="critical",
            outcome="unknown" if available is None else "healthy" if available else "unhealthy",
            provenance=provenance,
            observed_at=observed_at,
            data={"available": available},
        )

    def certificate(
        self, hostname: str, *, warning_days: int = 14, observed_at: float | None = None
    ) -> dict:
        stamp = timestamp(observed_at)
        try:
            result = local_certificate_status(hostname, warning_days=warning_days, now=stamp)
        except (RuntimeError, OSError):
            # Failure of the observer does not prove recovery of an old alert.
            result = {
                "outcome": "unknown",
                "severity": "warning",
                "reason": "certificate_observer_failed",
                "not_before": None,
                "expires_at": None,
                "warning_days": warning_days,
            }
        self.alerts.observe(
            code="tls_certificate",
            subject="development-https",
            outcome=result["outcome"],
            severity=result["severity"],
            observed_at=stamp,
            provenance="runtime",
            data={
                key: value for key, value in result.items() if key not in ("outcome", "severity")
            },
        )
        return {"outcome": result["outcome"], "reason": result["reason"]}

    def storage_mount(
        self, subject: str, available: bool | None, *, observed_at: float | None = None
    ) -> int | None:
        if subject not in STORAGE_LABELS or (available is not None and type(available) is not bool):
            raise ValueError("Use a fixed storage identity and an observed mount status")
        return self.alerts.observe(
            code="storage_unavailable",
            subject=subject,
            severity="critical",
            outcome="unknown" if available is None else "healthy" if available else "unhealthy",
            observed_at=observed_at,
            provenance="runtime",
            data={"required_mount": True, "available": available},
        )

    def storage(
        self,
        *,
        total_bytes: int | None,
        free_bytes: int | None,
        thresholds: StorageThresholds = StorageThresholds(),
        observed_at: float | None = None,
        provenance: str = "runtime",
        subject: str = "mirror-storage",
    ) -> int | None:
        if subject not in STORAGE_LABELS:
            raise ValueError("Use a fixed public storage identity")
        if total_bytes is None or free_bytes is None:
            if total_bytes is not None or free_bytes is not None:
                raise ValueError("Storage measurement must be wholly known or wholly unknown")
            outcome, severity = "unknown", "warning"
        else:
            if (
                type(total_bytes) is not int
                or type(free_bytes) is not int
                or total_bytes <= 0
                or not 0 <= free_bytes <= total_bytes
            ):
                raise ValueError("Invalid filesystem space measurement")
            ratio = free_bytes / total_bytes
            low = free_bytes < thresholds.min_free_bytes or ratio < thresholds.min_free_ratio
            outcome = "unhealthy" if low else "healthy"
            severity = "critical" if free_bytes < thresholds.min_free_bytes else "warning"
        return self.alerts.observe(
            code="disk_low",
            subject=subject,
            outcome=outcome,
            severity=severity,
            observed_at=observed_at,
            provenance=provenance,
            data={
                "total_bytes": total_bytes,
                "free_bytes": free_bytes,
                "min_free_bytes": thresholds.min_free_bytes,
                "min_free_ratio": thresholds.min_free_ratio,
            },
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
                release["state"] == "UP_TO_DATE"
                and observed is not None
                and observed == published
                and release["verified_at"] is not None
                and release["published_at"] is not None
                and release["published_at"] >= release["verified_at"]
            )
            if verified_publication:
                outcome, severity = "healthy", "warning"
            elif job and job["state"] in ("failed", "retry_wait"):
                outcome, severity = (
                    "unhealthy",
                    "critical" if job["state"] == "failed" else "warning",
                )
            else:
                outcome, severity = "unknown", "warning"
            self.alerts.observe(
                code="synchronization_failed",
                subject=release["id"],
                release_id=release["id"],
                outcome=outcome,
                severity=severity,
                provenance=provenance,
                observed_at=stamp,
                data={"job_state": job["state"] if job else None},
            )
            enabled = bool(release["transfer_enabled"])
            pending = (
                enabled
                and observed is not None
                and observed != published
                and release["detected_at"] is not None
            )
            delayed = pending and stamp - release["detected_at"] >= 4 * 3600
            self.alerts.observe(
                code="publication_delayed",
                subject=release["id"],
                release_id=release["id"],
                outcome="unhealthy"
                if delayed
                else "healthy"
                if verified_publication or not enabled
                else "unknown",
                severity="warning",
                provenance=provenance,
                observed_at=stamp,
                data={"transfer_enabled": enabled},
            )
            missed = release["consecutive_check_failures"]
            checked = release["last_successful_check"]
            check_age = stamp - checked if checked is not None else None
            overdue = check_age is not None and check_age >= 2 * 3600
            self.alerts.observe(
                code="upstream_check_failed",
                subject=release["id"],
                release_id=release["id"],
                outcome="unhealthy"
                if missed >= 2 or overdue
                else "healthy"
                if missed == 0 and check_age is not None and check_age >= 0
                else "unknown",
                severity="warning",
                provenance=provenance,
                observed_at=stamp,
                data={
                    "consecutive_check_failures": missed,
                    "seconds_since_successful_check": check_age,
                },
            )
            evaluated += 3
        return evaluated

    def collect_once(
        self,
        *,
        services: tuple[str, ...] = (),
        disk_path: Path | None = None,
        thresholds: StorageThresholds = StorageThresholds(),
        system_disk_path: Path | None = None,
        apt_disk_path: Path | None = None,
        system_thresholds: StorageThresholds = StorageThresholds(),
        apt_thresholds: StorageThresholds = StorageThresholds(),
        disk_require_mount: bool = False,
        apt_disk_require_mount: bool = False,
        tls_hostname: str | None = None,
        tls_warning_days: int = 14,
        observe_schedules: bool = False,
    ) -> dict:
        if type(disk_require_mount) is not bool or type(apt_disk_require_mount) is not bool:
            raise ValueError("Mount requirements must be explicit booleans")
        if (disk_require_mount and disk_path is None) or (
            apt_disk_require_mount and apt_disk_path is None
        ):
            raise ValueError("A required mount needs an explicit path")
        stamp = timestamp()
        collected = {}
        if type(observe_schedules) is not bool:
            raise ValueError("Scheduler observation must be explicit")
        if observe_schedules:
            from .sync_timing import collect_schedules

            collected["sync-schedules"] = collect_schedules(self.db_path)
        if tls_hostname is not None:
            collected["tls-certificate"] = self.certificate(
                tls_hostname, warning_days=tls_warning_days, observed_at=stamp
            )
        for unit in services:
            if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,120}\.service", unit):
                raise ValueError("Use explicit systemd service units")
            available = None
            try:
                result = subprocess.run(
                    ["systemctl", "show", "--property=LoadState,ActiveState", "--", unit],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                values = dict(
                    line.split("=", 1) for line in result.stdout.splitlines() if "=" in line
                )
                if result.returncode == 0 and values.get("LoadState") == "loaded":
                    state = values.get("ActiveState")
                    if state in ("active", "inactive", "failed"):
                        available = state == "active"
            except (OSError, subprocess.TimeoutExpired):
                pass
            self.service(unit, available, observed_at=stamp)
            collected[unit] = (
                "unknown" if available is None else "available" if available else "unavailable"
            )
        for path, subject, limits, label, required in (
            (disk_path, "mirror-storage", thresholds, "storage", disk_require_mount),
            (system_disk_path, "system-storage", system_thresholds, "system-storage", False),
            (apt_disk_path, "apt-cache", apt_thresholds, "apt-cache", apt_disk_require_mount),
        ):
            if path is None:
                continue
            try:
                if required:
                    total, free = required_mount_usage(path)
                else:
                    usage = shutil.disk_usage(path)
                    total, free = usage.total, usage.free
            except OSError:
                total, free = None, None
            if required:
                self.storage_mount(subject, total is not None, observed_at=stamp)
            self.storage(
                total_bytes=total,
                free_bytes=free,
                thresholds=limits,
                observed_at=stamp,
                subject=subject,
            )
            collected[label] = (
                "observed" if total is not None else "unavailable" if required else "unknown"
            )
        return {
            "collected": collected,
            "synchronization_rules_evaluated": self.synchronization(observed_at=stamp),
        }


def storage_mount_state(connection, subject: str, *, now: float, max_age: float = 180) -> str:
    """Required targets fail closed until a fresh, real mount observation exists."""
    row = connection.execute(
        "SELECT outcome,observed_at,data FROM monitor_observations "
        "WHERE code='storage_unavailable' AND subject=? AND provenance='runtime'",
        (subject,),
    ).fetchone()
    if row is None or not 0 <= now - row["observed_at"] <= max_age:
        return "unknown"
    try:
        data = json.loads(row["data"])
        if data.get("required_mount") is not True:
            return "unknown"
        if row["outcome"] == "healthy" and data.get("available") is True:
            return "available"
        if row["outcome"] == "unhealthy" and data.get("available") is False:
            return "unavailable"
    except (TypeError, ValueError, AttributeError):
        pass
    return "unknown"


def storage_snapshot(
    connection, *, now: float, max_age: float = 180
) -> tuple[int | None, int | None]:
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
