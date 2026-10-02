"""Durable collector snapshots and privacy-safe public freshness boundaries."""

import json
from pathlib import Path

from .database import transaction
from .timestamps import utc

SUPPORT_NOTICE = (
    "Debian 11 standard LTS ended on 2026-08-31; retained downloads do not imply security support."
)


def save_packages(db_path: Path, observations: list[dict], *, observed_at: float) -> None:
    with transaction(db_path) as connection:
        expected = {row[0] for row in connection.execute("SELECT id FROM packages")}
        if {row["id"] for row in observations} != expected or len(observations) != len(expected):
            raise ValueError("A package observation must cover the configured catalog exactly once")
        for row in observations:
            if (
                row["health"] not in ("available", "degraded", "unavailable", "unknown")
                or row["provenance"] != "runtime"
            ):
                raise ValueError("Invalid package observation")
            description = row["description"] + (
                " " + SUPPORT_NOTICE if row["id"] == "debian-11-amd64" else ""
            )
            connection.execute(
                "UPDATE packages SET health=?,last_check=?,description=?,base_url=? WHERE id=?",
                (row["health"], row["last_check"], description, row["base_url"], row["id"]),
            )
        connection.execute(
            "INSERT INTO runtime_snapshots(name,observed_at,payload) VALUES('packages',?,?) "
            "ON CONFLICT(name) DO UPDATE SET observed_at=excluded.observed_at,payload=excluded.payload",
            (observed_at, json.dumps(observations)),
        )


def save_metrics(db_path: Path, snapshot: dict) -> None:
    with transaction(db_path) as connection:
        connection.execute(
            "INSERT INTO runtime_snapshots(name,observed_at,payload) VALUES('metrics',?,?) "
            "ON CONFLICT(name) DO UPDATE SET observed_at=excluded.observed_at,payload=excluded.payload",
            (snapshot["generated_at"], json.dumps(snapshot)),
        )


def metrics_public(connection, *, now: float, max_age: int) -> dict:
    row = connection.execute("SELECT * FROM runtime_snapshots WHERE name='metrics'").fetchone()
    if row is None:
        return {
            "state": "not_configured",
            "generated_at": None,
            "window_start": None,
            "window_seconds": None,
            "sources": {},
            "stats": {"download_bytes": None, "cache_hit_ratio": None},
        }
    result = json.loads(row["payload"])
    fresh = 0 <= now - row["observed_at"] <= max_age
    result["state"] = "observed" if fresh else "stale"
    result["generated_at"] = utc(result["generated_at"])
    result["window_start"] = utc(result["window_start"])
    for source in result["sources"].values():
        source["last_event_at"] = utc(source["last_event_at"])
        if not fresh:
            source["state"] = "stale"
            for name, value in source.items():
                if isinstance(value, (float, int)):
                    source[name] = None
    if not fresh:
        result["stats"] = {"download_bytes": None, "cache_hit_ratio": None}
    return result
