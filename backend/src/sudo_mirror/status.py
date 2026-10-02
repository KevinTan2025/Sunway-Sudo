"""Public status projections; internal diagnostics never leave this boundary."""

from datetime import datetime, timezone
import time
from urllib.parse import urlsplit

from .config import Settings
from .database import check_schema, connect

WARNINGS = {
    "not_configured": "Mirror synchronization is not configured.",
    "retry_scheduled": "Synchronization failed; a retry is scheduled.",
    "synchronization_failed": "Synchronization exhausted its retry schedule.",
    "publication_unverified": "No verified publication has been recorded for this work.",
    "delayed": "An observed update has not been published within four hours.",
}
ALERT_MESSAGES = {
    "synchronization_failed": "Mirror synchronization requires attention.",
    "disk_low": "Available mirror storage is below its configured threshold.",
    "upstream_check_failed": "The upstream metadata check requires attention.",
    "integrity_failed": "An integrity check failed; the candidate was not published.",
    "service_unavailable": "A monitored service is unavailable.",
}


def utc(value: float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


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
        alerts = [{
            "id": row["id"], "fingerprint": row["fingerprint"], "severity": row["severity"],
            "code": row["code"], "release_id": row["release_id"],
            "message": ALERT_MESSAGES.get(row["code"], "An operational condition requires attention."),
            "first_seen": utc(row["first_seen"]), "last_seen": utc(row["last_seen"]),
            "resolved": row["resolved_at"] is not None, "resolved_at": utc(row["resolved_at"]),
        } for row in connection.execute("SELECT * FROM alerts ORDER BY last_seen DESC, id DESC LIMIT 100")]
    return {
        "environment": settings.environment, "generated_at": utc(stamp),
        "version": {"version": settings.version, "commit": settings.commit},
        "summary": {"package_state": _package_summary(packages), "iso_state": _iso_summary(releases)},
        "packages": packages, "releases": releases,
        "stats": {"download_bytes": None, "cache_hit_ratio": None,
                  "storage_total_bytes": None, "storage_free_bytes": None},
        "alerts": alerts,
    }
