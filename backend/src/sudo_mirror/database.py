"""SQLite schema and connection boundaries."""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
from typing import Iterator

SCHEMA_VERSION = 5

SCHEMA = """
CREATE TABLE IF NOT EXISTS packages (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    architecture TEXT NOT NULL,
    health TEXT NOT NULL DEFAULT 'not_configured',
    last_check REAL,
    description TEXT NOT NULL,
    base_url TEXT
);
CREATE TABLE IF NOT EXISTS releases (
    id TEXT PRIMARY KEY,
    distribution TEXT NOT NULL,
    version TEXT NOT NULL,
    variant TEXT NOT NULL,
    architecture TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'not_configured',
    last_check REAL,
    last_successful_check REAL,
    consecutive_check_failures INTEGER NOT NULL DEFAULT 0,
    detected_at REAL,
    queued_at REAL,
    started_at REAL,
    verified_at REAL,
    published_at REAL,
    checksum_url TEXT,
    signature_url TEXT,
    download_url TEXT,
    bytes INTEGER CHECK (bytes IS NULL OR bytes >= 0),
    warning_code TEXT DEFAULT 'not_configured',
    provenance TEXT NOT NULL DEFAULT 'unobserved'
        CHECK (provenance IN ('unobserved', 'fixture', 'upstream')),
    resync_required INTEGER NOT NULL DEFAULT 0 CHECK (resync_required IN (0, 1)),
    pending_fingerprint TEXT,
    pending_provenance TEXT,
    CHECK ((resync_required = 0 AND pending_fingerprint IS NULL AND pending_provenance IS NULL)
        OR (resync_required = 1 AND pending_fingerprint IS NOT NULL AND pending_provenance IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    release_id TEXT NOT NULL REFERENCES releases(id),
    fingerprint TEXT NOT NULL,
    provenance TEXT NOT NULL CHECK (provenance IN ('fixture', 'upstream')),
    state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'retry_wait', 'succeeded', 'failed', 'superseded')),
    queued_at REAL NOT NULL,
    available_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    lease_owner TEXT,
    lease_token TEXT,
    lease_expires_at REAL,
    heartbeat_at REAL,
    last_error TEXT,
    UNIQUE (release_id, fingerprint),
    CHECK ((state = 'running' AND lease_owner IS NOT NULL AND lease_token IS NOT NULL
                AND lease_expires_at IS NOT NULL AND heartbeat_at IS NOT NULL)
        OR (state != 'running' AND lease_owner IS NULL AND lease_token IS NULL
                AND lease_expires_at IS NULL AND heartbeat_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS jobs_single_running ON jobs ((1)) WHERE state = 'running';
CREATE UNIQUE INDEX IF NOT EXISTS jobs_one_active_per_release ON jobs (release_id)
    WHERE state IN ('queued', 'running', 'retry_wait');
CREATE INDEX IF NOT EXISTS jobs_due ON jobs (available_at, id) WHERE state IN ('queued', 'retry_wait');
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    code TEXT NOT NULL,
    release_id TEXT REFERENCES releases(id),
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    resolved_at REAL,
    details TEXT
);
CREATE TABLE IF NOT EXISTS alert_events (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    event TEXT NOT NULL CHECK (event IN ('raised', 'acknowledged', 'resolved', 'reopened', 'escalated')),
    occurred_at REAL NOT NULL,
    actor TEXT
);
CREATE TABLE IF NOT EXISTS monitor_observations (
    fingerprint TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    subject TEXT NOT NULL,
    release_id TEXT REFERENCES releases(id),
    outcome TEXT NOT NULL CHECK (outcome IN ('healthy', 'unhealthy', 'unknown')),
    observed_at REAL NOT NULL,
    provenance TEXT NOT NULL CHECK (provenance IN ('runtime', 'fixture', 'unobserved')),
    data TEXT
);
CREATE TABLE IF NOT EXISTS iso_candidates (
    release_id TEXT NOT NULL REFERENCES releases(id),
    fingerprint TEXT NOT NULL,
    manifest BLOB NOT NULL,
    signature BLOB NOT NULL,
    signature_name TEXT NOT NULL,
    filename TEXT NOT NULL,
    point_version TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    declared_bytes INTEGER NOT NULL CHECK (declared_bytes > 0),
    source_url TEXT NOT NULL,
    manifest_url TEXT NOT NULL,
    signer_fingerprint TEXT NOT NULL,
    provenance TEXT NOT NULL CHECK (provenance IN ('upstream', 'fixture')),
    checked_at REAL NOT NULL,
    PRIMARY KEY (release_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS job_attempts (
    id INTEGER PRIMARY KEY,
    job_id INTEGER NOT NULL REFERENCES jobs(id),
    lease_token TEXT NOT NULL UNIQUE,
    started_at REAL NOT NULL,
    transferred_at REAL,
    verified_at REAL,
    publishing_at REAL,
    finished_at REAL,
    outcome TEXT,
    error_code TEXT,
    engine TEXT
);
CREATE TABLE IF NOT EXISTS iso_publications (
    id INTEGER PRIMARY KEY,
    release_id TEXT NOT NULL REFERENCES releases(id),
    fingerprint TEXT NOT NULL,
    job_id INTEGER NOT NULL REFERENCES jobs(id),
    lease_token TEXT NOT NULL,
    directory_name TEXT NOT NULL,
    previous_directory TEXT,
    state TEXT NOT NULL CHECK (state IN ('prepared', 'committed', 'abandoned')),
    verified_at REAL NOT NULL,
    published_at REAL,
    UNIQUE (release_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS runtime_snapshots (
    name TEXT PRIMARY KEY CHECK (name IN ('packages', 'metrics')),
    observed_at REAL NOT NULL,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS metric_cursors (
    source TEXT PRIMARY KEY CHECK (source IN ('nginx-apt','nginx-iso','acng')),
    observed_at REAL NOT NULL,
    state TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS metric_daily (
    day TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('nginx-apt','nginx-iso','acng')),
    observed INTEGER NOT NULL DEFAULT 0 CHECK (observed IN (0,1)),
    coverage_start REAL,
    coverage_end REAL,
    counters TEXT NOT NULL,
    reasons TEXT NOT NULL DEFAULT '[]',
    peak_complete INTEGER NOT NULL DEFAULT 1 CHECK (peak_complete IN (0,1)),
    peak_bytes INTEGER NOT NULL DEFAULT 0 CHECK (peak_bytes >= 0),
    PRIMARY KEY (day,source)
);
CREATE TABLE IF NOT EXISTS metric_peak_buckets (
    second INTEGER PRIMARY KEY,
    bytes INTEGER NOT NULL CHECK (bytes >= 0)
);
CREATE TABLE IF NOT EXISTS metric_rollup_state (
    id INTEGER PRIMARY KEY CHECK (id=1),
    last_collected REAL,
    sealed_before INTEGER,
    recovery_pending INTEGER NOT NULL DEFAULT 0 CHECK (recovery_pending IN (0,1))
);
CREATE TABLE IF NOT EXISTS network_baseline (
    id INTEGER PRIMARY KEY CHECK (id=1),
    last_attempt REAL NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('not_configured','baseline','observed','unavailable')),
    reason TEXT,
    sampled_at REAL,
    monotonic_at REAL,
    boot_time REAL,
    boot_id TEXT,
    interfaces TEXT,
    counters TEXT,
    last_sample_at REAL
);
CREATE TABLE IF NOT EXISTS network_daily (
    day TEXT PRIMARY KEY,
    samples INTEGER NOT NULL DEFAULT 0 CHECK (samples >= 0),
    covered_seconds REAL NOT NULL DEFAULT 0 CHECK (covered_seconds >= 0),
    coverage_start REAL,
    coverage_end REAL,
    peak_egress REAL CHECK (peak_egress IS NULL OR peak_egress >= 0),
    peak_ingress REAL CHECK (peak_ingress IS NULL OR peak_ingress >= 0),
    reasons TEXT NOT NULL DEFAULT '[]'
);
"""

ALERT_COLUMNS = {
    "subject": "TEXT NOT NULL DEFAULT ''",
    "acknowledged_at": "REAL",
    "acknowledged_by": "TEXT",
    "occurrences": "INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1)",
    "reopened_count": "INTEGER NOT NULL DEFAULT 0 CHECK (reopened_count >= 0)",
    "provenance": "TEXT NOT NULL DEFAULT 'unobserved' CHECK (provenance IN ('runtime', 'fixture', 'unobserved'))",
}
RELEASE_COLUMNS = {
    "observed_fingerprint": "TEXT",
    "published_fingerprint": "TEXT",
    "discovery_token": "TEXT",
    "transfer_enabled": "INTEGER NOT NULL DEFAULT 0 CHECK (transfer_enabled IN (0, 1))",
}


@contextmanager
def connect(path: Path, *, readonly: bool = False) -> Iterator[sqlite3.Connection]:
    if readonly:
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    else:
        connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    if readonly:
        connection.execute("PRAGMA query_only = ON")
    try:
        yield connection
    finally:
        connection.close()


@contextmanager
def transaction(path: Path) -> Iterator[sqlite3.Connection]:
    with connect(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise


def initialize(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # SQLite inherits the database mode for WAL/SHM files. Create privately before
    # it writes any data, without changing the process umask or existing files.
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    except FileExistsError:
        pass
    else:
        os.close(descriptor)
    with connect(path) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1, 2, 3, 4, SCHEMA_VERSION):
            raise RuntimeError("Unsupported database schema version")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
        try:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(alerts)")}
            for name, definition in ALERT_COLUMNS.items():
                if name not in columns:
                    connection.execute(f"ALTER TABLE alerts ADD COLUMN {name} {definition}")
            columns = {row[1] for row in connection.execute("PRAGMA table_info(releases)")}
            for name, definition in RELEASE_COLUMNS.items():
                if name not in columns:
                    connection.execute(f"ALTER TABLE releases ADD COLUMN {name} {definition}")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS alerts_lifecycle ON alerts (resolved_at, acknowledged_at, last_seen)"
            )
            for distribution, versions in (
                ("Ubuntu", ("22.04", "24.04", "26.04")),
                ("Debian", ("11", "12", "13")),
            ):
                for version_name in versions:
                    package_id = f"{distribution.lower()}-{version_name}-amd64"
                    connection.execute(
                        "INSERT OR IGNORE INTO packages (id, name, version, architecture, description) VALUES (?, ?, ?, ?, ?)",
                        (
                            package_id,
                            distribution,
                            version_name,
                            "amd64",
                            "On-demand binary package cache is not configured.",
                        ),
                    )
                    variants = ("desktop", "server") if distribution == "Ubuntu" else ("dvd-1",)
                    for variant in variants:
                        connection.execute(
                            "INSERT OR IGNORE INTO releases (id, distribution, version, variant, architecture) VALUES (?, ?, ?, ?, ?)",
                            (
                                f"{distribution.lower()}-{version_name}-{variant}-amd64",
                                distribution,
                                version_name,
                                variant,
                                "amd64",
                            ),
                        )
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise


def check_schema(connection: sqlite3.Connection) -> None:
    if connection.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
        raise RuntimeError("Unsupported database schema version")
    connection.execute("SELECT id, health FROM packages LIMIT 1").fetchone()
    connection.execute(
        "SELECT id, state, provenance, observed_fingerprint, published_fingerprint FROM releases LIMIT 1"
    ).fetchone()
    connection.execute("SELECT id, state, lease_token FROM jobs LIMIT 1").fetchone()
    connection.execute("SELECT id, code, acknowledged_at FROM alerts LIMIT 1").fetchone()
    connection.execute("SELECT fingerprint, outcome FROM monitor_observations LIMIT 1").fetchone()
    connection.execute("SELECT alert_id, event FROM alert_events LIMIT 1").fetchone()
    connection.execute("SELECT release_id, fingerprint FROM iso_candidates LIMIT 1").fetchone()
    connection.execute("SELECT name, observed_at FROM runtime_snapshots LIMIT 1").fetchone()
    connection.execute("SELECT source, observed_at FROM metric_cursors LIMIT 1").fetchone()
    connection.execute("SELECT day, source FROM metric_daily LIMIT 1").fetchone()
    connection.execute("SELECT second, bytes FROM metric_peak_buckets LIMIT 1").fetchone()
    connection.execute("SELECT id, last_collected FROM metric_rollup_state LIMIT 1").fetchone()
    connection.execute("SELECT id, last_attempt, boot_id FROM network_baseline LIMIT 1").fetchone()
    connection.execute("SELECT day, samples FROM network_daily LIMIT 1").fetchone()


def ready(path: Path) -> bool:
    try:
        with connect(path, readonly=True) as connection:
            check_schema(connection)
        return True
    except (sqlite3.Error, RuntimeError, OSError):
        return False
