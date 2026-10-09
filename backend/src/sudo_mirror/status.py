"""Public status projections; internal diagnostics never leave this boundary."""

import time
from urllib.parse import urlsplit

from .config import Settings
from .database import check_schema, connect
from .alerts import list_public
from .monitor import storage_snapshot, storage_mount_state
from .timestamps import utc
from .observations import metrics_public, SUPPORT_NOTICE
from .package_policy import package_support
from .sync_timing import package_timing, release_timing, schedule_snapshot

WARNINGS = {
    "not_configured": "Mirror synchronization is not configured.",
    "retry_scheduled": "Synchronization failed; a retry is scheduled.",
    "synchronization_failed": "Synchronization exhausted its retry schedule.",
    "publication_unverified": "No verified publication has been recorded for this work.",
    "delayed": "An observed update has not been published within four hours.",
    "transfer_not_enabled": "Signed upstream metadata was checked; transfer is not enabled for this release.",
    "upstream_check_failed": "The latest upstream metadata check failed; existing verified downloads are retained.",
    "publication_missing": "The recorded publication could not be verified on disk.",
    "recovery_revalidation_required": "Recovered state requires fresh observations and verified content downloads.",
}


def public_url(value: str | None, settings: Settings) -> str | None:
    if value is None or settings.public_base_url is None:
        return None
    expected = urlsplit(settings.public_base_url)
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or parsed.netloc != expected.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        return None
    return value


def _package_summary(packages: list[dict]) -> str:
    states = {item["health"].lower() for item in packages}
    if not states or states == {"not_configured"}:
        return "not_configured"
    if "unavailable" in states:
        return "unavailable"
    if "degraded" in states:
        return "degraded"
    if states == {"available"}:
        return "available"
    return "unknown"


def _iso_summary(releases: list[dict]) -> str:
    states = {item["state"].upper() for item in releases}
    for state in (
        "FAILED",
        "DELAYED",
        "RETRY_SCHEDULED",
        "PUBLISHING",
        "VERIFYING",
        "SYNCING",
        "UPDATE_PENDING",
        "CHECKING",
    ):
        if state in states:
            return state
    if states == {"UP_TO_DATE"}:
        return "UP_TO_DATE"
    if not states or states == {"NOT_CONFIGURED"}:
        return "not_configured"
    return "unknown"


def build_status(settings: Settings, *, now: float | None = None) -> dict:
    stamp = time.time() if now is None else now
    with connect(settings.db_path, readonly=True) as connection:
        connection.execute("BEGIN")
        check_schema(connection)
        iso_storage = (
            storage_mount_state(connection, "mirror-storage", now=stamp)
            if settings.iso_storage_required
            else "available"
        )
        apt_storage = (
            storage_mount_state(connection, "apt-cache", now=stamp)
            if settings.apt_storage_required
            else "available"
        )
        packages = []
        package_schedule = schedule_snapshot(connection, "packages", now=stamp)
        iso_schedule = schedule_snapshot(connection, "iso", now=stamp)
        for row in connection.execute("SELECT * FROM packages ORDER BY name, version"):
            stale = (
                row["last_check"] is not None
                and not 0 <= stamp - row["last_check"] <= settings.package_max_age_seconds
            )
            description = (
                "The last APT health observation is stale; current availability is unknown."
                if stale
                else row["description"]
            )
            if apt_storage != "available":
                description = (
                    "APT cache storage is unavailable; its required mount must be restored."
                    if apt_storage == "unavailable"
                    else "APT cache storage availability is unconfirmed because the required mount observation is missing or stale."
                )
            if row["id"] == "debian-11-amd64" and SUPPORT_NOTICE not in description:
                description += " " + SUPPORT_NOTICE
            packages.append(
                {
                    "id": row["id"],
                    "name": row["name"],
                    "version": row["version"],
                    "architecture": row["architecture"],
                    "health": "unavailable"
                    if apt_storage != "available"
                    else "unknown"
                    if stale
                    else row["health"],
                    "last_check": utc(row["last_check"]),
                    "sync": package_timing(
                        row, package_schedule, storage_available=apt_storage == "available"
                    ),
                    "description": description,
                    **package_support(row["id"], now=stamp),
                    "provenance": "runtime" if row["last_check"] is not None else "unobserved",
                    "base_url": public_url(row["base_url"], settings)
                    if apt_storage == "available"
                    else None,
                }
            )
        releases = []
        active_jobs = {
            job["release_id"]: job
            for job in connection.execute(
                "SELECT * FROM jobs WHERE state IN ('queued','running','retry_wait')"
            )
        }
        for row in connection.execute(
            "SELECT * FROM releases ORDER BY distribution, version, variant"
        ):
            releases.append(
                {
                    "id": row["id"],
                    "distribution": row["distribution"],
                    "version": row["version"],
                    "variant": row["variant"],
                    "architecture": row["architecture"],
                    "state": row["state"] if iso_storage == "available" else "unknown",
                    "sync": release_timing(
                        row,
                        active_jobs.get(row["id"]),
                        iso_schedule,
                        now=stamp,
                        storage_available=iso_storage == "available",
                    ),
                    "last_check": utc(row["last_check"]),
                    "published_at": utc(row["published_at"]),
                    "checksum_url": public_url(row["checksum_url"], settings)
                    if iso_storage == "available"
                    else None,
                    "signature_url": public_url(row["signature_url"], settings)
                    if iso_storage == "available"
                    else None,
                    "download_url": public_url(row["download_url"], settings)
                    if iso_storage == "available"
                    else None,
                    "queued_at": utc(row["queued_at"]),
                    "bytes": row["bytes"],
                    "last_successful_check": utc(row["last_successful_check"]),
                    "detected_at": utc(row["detected_at"]),
                    "verified_at": utc(row["verified_at"]),
                    "consecutive_check_failures": row["consecutive_check_failures"],
                    "support_notice": (
                        "Debian 11 standard LTS ended on 2026-08-31; retained images do not imply security support."
                        if row["distribution"] == "Debian" and row["version"] == "11"
                        else None
                    ),
                    "warning": (
                        WARNINGS.get(row["warning_code"])
                        if iso_storage == "available"
                        else "ISO storage is unavailable; downloads are hidden until the required mount is restored."
                        if iso_storage == "unavailable"
                        else "ISO storage availability is unconfirmed because the required mount observation is missing or stale; downloads are hidden."
                    ),
                    "provenance": row["provenance"],
                }
            )
        alerts = list_public(connection)
        storage_total, storage_free = storage_snapshot(connection, now=stamp)
        if iso_storage != "available":
            storage_total, storage_free = None, None
        metrics = metrics_public(connection, now=stamp, max_age=settings.metrics_max_age_seconds)
    return {
        "environment": settings.environment,
        "generated_at": utc(stamp),
        "version": {"version": settings.version, "commit": settings.commit},
        "summary": {
            "package_state": _package_summary(packages),
            "iso_state": _iso_summary(releases),
        },
        "packages": packages,
        "releases": releases,
        "stats": {
            **metrics["stats"],
            "storage_total_bytes": storage_total,
            "storage_free_bytes": storage_free,
        },
        "metrics": metrics,
        "alerts": alerts,
    }
