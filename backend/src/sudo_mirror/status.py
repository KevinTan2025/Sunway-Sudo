"""Public status projections; internal diagnostics never leave this boundary."""

import time
from urllib.parse import urlsplit

from .config import Settings
from .database import check_schema, connect
from .alerts import list_public
from .monitor import storage_snapshot
from .timestamps import utc

WARNINGS = {
    "not_configured": "Mirror synchronization is not configured.",
    "retry_scheduled": "Synchronization failed; a retry is scheduled.",
    "synchronization_failed": "Synchronization exhausted its retry schedule.",
    "publication_unverified": "No verified publication has been recorded for this work.",
    "delayed": "An observed update has not been published within four hours.",
}
def public_url(value: str | None, settings: Settings) -> str | None:
    if value is None or settings.public_base_url is None:
        return None
    expected = urlsplit(settings.public_base_url)
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or parsed.netloc != expected.netloc or parsed.username
            or parsed.password or parsed.query or parsed.fragment):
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
    for state in ("FAILED", "DELAYED", "RETRY_SCHEDULED", "PUBLISHING", "VERIFYING", "SYNCING", "UPDATE_PENDING", "CHECKING"):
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
        packages = []
        for row in connection.execute("SELECT * FROM packages ORDER BY name, version"):
            packages.append({
                "id": row["id"], "name": row["name"], "version": row["version"],
                "architecture": row["architecture"], "health": row["health"],
                "last_check": utc(row["last_check"]), "description": row["description"],
                "base_url": public_url(row["base_url"], settings),
            })
        releases = []
        for row in connection.execute("SELECT * FROM releases ORDER BY distribution, version, variant"):
            releases.append({
                "id": row["id"], "distribution": row["distribution"], "version": row["version"],
                "variant": row["variant"], "architecture": row["architecture"], "state": row["state"],
                "last_check": utc(row["last_check"]), "published_at": utc(row["published_at"]),
                "checksum_url": public_url(row["checksum_url"], settings),
                "signature_url": public_url(row["signature_url"], settings),
                "download_url": public_url(row["download_url"], settings),
                "queued_at": utc(row["queued_at"]), "bytes": row["bytes"],
                "warning": WARNINGS.get(row["warning_code"]), "provenance": row["provenance"],
            })
        alerts = list_public(connection)
        storage_total, storage_free = storage_snapshot(connection, now=stamp)
    return {
        "environment": settings.environment, "generated_at": utc(stamp),
        "version": {"version": settings.version, "commit": settings.commit},
        "summary": {"package_state": _package_summary(packages), "iso_state": _iso_summary(releases)},
        "packages": packages, "releases": releases,
        "stats": {"download_bytes": None, "cache_hit_ratio": None,
                  "storage_total_bytes": storage_total, "storage_free_bytes": storage_free},
        "alerts": alerts,
    }
