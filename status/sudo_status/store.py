"""Append-only SQLite evidence store. Observations are never updated or deleted."""

import os
from pathlib import Path
import re
import sqlite3

from . import config

SCHEMA_VERSION = "1"
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    started_at INTEGER NOT NULL,
    first_slot INTEGER,
    last_slot INTEGER,
    collector_version TEXT NOT NULL,
    protocol_hash TEXT NOT NULL,
    host TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS samples (
    slot INTEGER NOT NULL CHECK (slot % 60 = 0),
    series TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'missing')),
    reason TEXT NOT NULL,
    detail TEXT,
    http_status INTEGER,
    elapsed_ms INTEGER,
    start_offset_ms INTEGER,
    address TEXT,
    target_path TEXT,
    version TEXT,
    commit_sha TEXT,
    clock_synchronized INTEGER,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (slot, series)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS controls (
    slot INTEGER NOT NULL CHECK (slot % 60 = 0),
    family TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'failed')),
    target TEXT,
    reason TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    PRIMARY KEY (slot, family)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS windows (
    name TEXT PRIMARY KEY,
    start_slot INTEGER NOT NULL CHECK (start_slot % 60 = 0),
    end_slot INTEGER NOT NULL CHECK (end_slot % 60 = 0 AND end_slot > start_slot),
    protocol_hash TEXT NOT NULL,
    registered_at INTEGER NOT NULL CHECK (registered_at < start_slot)
);
CREATE TABLE IF NOT EXISTS maintenance (
    id INTEGER PRIMARY KEY,
    start_slot INTEGER NOT NULL CHECK (start_slot % 60 = 0),
    end_slot INTEGER NOT NULL CHECK (end_slot % 60 = 0 AND end_slot > start_slot),
    scope TEXT NOT NULL,
    reason TEXT NOT NULL,
    registered_at INTEGER NOT NULL CHECK (registered_at < start_slot)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT,
    run_id TEXT
);
CREATE INDEX IF NOT EXISTS samples_by_series ON samples (series, slot);
"""
for table in ("samples", "controls", "windows", "maintenance", "events"):
    SCHEMA += (
        f"CREATE TRIGGER IF NOT EXISTS {table}_append_only_update BEFORE UPDATE ON {table} "
        "BEGIN SELECT RAISE(ABORT, 'append_only'); END;\n"
        f"CREATE TRIGGER IF NOT EXISTS {table}_append_only_delete BEFORE DELETE ON {table} "
        "BEGIN SELECT RAISE(ABORT, 'append_only'); END;\n"
    )

NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")
SCOPES = {"all", *config.TARGETS, *config.SERIES}
SAMPLE_FIELDS = (
    "slot",
    "series",
    "outcome",
    "reason",
    "detail",
    "http_status",
    "elapsed_ms",
    "start_offset_ms",
    "address",
    "target_path",
    "version",
    "commit_sha",
    "clock_synchronized",
    "run_id",
    "recorded_at",
)


class StoreError(ValueError):
    pass


class Store:
    def __init__(self, path):
        path = Path(path)
        created = not path.exists()
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        stored = self.db.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
        if stored is None:
            self.db.execute("INSERT INTO meta (key, value) VALUES ('schema', ?)", (SCHEMA_VERSION,))
        elif stored["value"] != SCHEMA_VERSION:
            raise StoreError("unsupported_schema")
        if created and os.name == "posix":
            os.chmod(path, 0o640)

    def close(self):
        self.db.close()

    def start_run(self, run_id, started_at, collector_version, protocol_hash, host):
        self.db.execute(
            "INSERT INTO runs (run_id, started_at, collector_version, protocol_hash, host) "
            "VALUES (?, ?, ?, ?, ?)",
            (run_id, started_at, collector_version, protocol_hash, host),
        )

    def write_slot(self, run_id, slot, samples, controls=()):
        """Store one slot atomically and advance the run heartbeat to that slot."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.executemany(
                f"INSERT INTO samples ({', '.join(SAMPLE_FIELDS)}) "
                f"VALUES ({', '.join('?' * len(SAMPLE_FIELDS))})",
                [tuple(sample.get(name) for name in SAMPLE_FIELDS) for sample in samples],
            )
            self.db.executemany(
                "INSERT INTO controls (slot, family, outcome, target, reason, run_id) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (slot, item["family"], item["outcome"], item["target"], item["reason"], run_id)
                    for item in controls
                ],
            )
            self.db.execute(
                "UPDATE runs SET first_slot = COALESCE(first_slot, ?), last_slot = ? "
                "WHERE run_id = ?",
                (slot, slot, run_id),
            )
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def add_event(self, at, kind, detail=None, run_id=None):
        self.db.execute(
            "INSERT INTO events (at, kind, detail, run_id) VALUES (?, ?, ?, ?)",
            (at, kind, detail, run_id),
        )

    def add_window(self, name, start_slot, end_slot, protocol_hash, registered_at):
        if not NAME.fullmatch(name):
            raise StoreError("invalid_window_name")
        if start_slot % 60 or end_slot % 60 or end_slot <= start_slot:
            raise StoreError("window_must_cover_whole_minutes")
        if start_slot <= registered_at:
            raise StoreError("window_must_be_registered_before_it_starts")
        try:
            self.db.execute(
                "INSERT INTO windows (name, start_slot, end_slot, protocol_hash, registered_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (name, start_slot, end_slot, protocol_hash, registered_at),
            )
        except sqlite3.IntegrityError:
            raise StoreError("window_already_registered") from None

    def add_maintenance(self, start_slot, end_slot, scope, reason, registered_at):
        if scope not in SCOPES:
            raise StoreError("invalid_maintenance_scope")
        if (
            not isinstance(reason, str)
            or not 1 <= len(reason) <= 200
            or any(ord(character) < 32 for character in reason)
        ):
            raise StoreError("invalid_maintenance_reason")
        if start_slot % 60 or end_slot % 60 or end_slot <= start_slot:
            raise StoreError("maintenance_must_cover_whole_minutes")
        if start_slot <= registered_at:
            raise StoreError("maintenance_must_be_registered_before_it_starts")
        cursor = self.db.execute(
            "INSERT INTO maintenance (start_slot, end_slot, scope, reason, registered_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (start_slot, end_slot, scope, reason, registered_at),
        )
        return cursor.lastrowid

    def window(self, name):
        row = self.db.execute("SELECT * FROM windows WHERE name = ?", (name,)).fetchone()
        if row is None:
            raise StoreError("unknown_window")
        return dict(row)

    def windows(self):
        return [dict(row) for row in self.db.execute("SELECT * FROM windows ORDER BY start_slot")]

    def maintenance(self):
        return [
            dict(row)
            for row in self.db.execute("SELECT * FROM maintenance ORDER BY start_slot, id")
        ]

    def runs(self):
        return [dict(row) for row in self.db.execute("SELECT * FROM runs ORDER BY started_at")]

    def samples(self, start_slot, end_slot):
        return {
            (row["slot"], row["series"]): dict(row)
            for row in self.db.execute(
                "SELECT * FROM samples WHERE slot >= ? AND slot < ?", (start_slot, end_slot)
            )
        }

    def controls(self, start_slot, end_slot):
        return [
            dict(row)
            for row in self.db.execute(
                "SELECT * FROM controls WHERE slot >= ? AND slot < ? ORDER BY slot, family",
                (start_slot, end_slot),
            )
        ]

    def latest(self, series, since_slot):
        return [
            dict(row)
            for row in self.db.execute(
                "SELECT * FROM samples WHERE series = ? AND slot >= ? ORDER BY slot DESC",
                (series, since_slot),
            )
        ]

    def slot_bounds(self):
        row = self.db.execute(
            "SELECT MIN(slot) AS first, MAX(slot) AS last FROM samples"
        ).fetchone()
        return row["first"], row["last"]

    def latest_sample(self, series):
        row = self.db.execute(
            "SELECT * FROM samples WHERE series = ? ORDER BY slot DESC LIMIT 1", (series,)
        ).fetchone()
        return dict(row) if row else None

    def outcome_since(self, series, outcome, slot):
        """Return the first slot of the uninterrupted run of ``outcome`` ending at ``slot``."""
        row = self.db.execute(
            "SELECT MAX(slot) AS slot FROM samples WHERE series = ? AND outcome != ? AND slot < ?",
            (series, outcome, slot),
        ).fetchone()
        if row["slot"] is not None:
            return row["slot"] + 60
        row = self.db.execute(
            "SELECT MIN(slot) AS slot FROM samples WHERE series = ?", (series,)
        ).fetchone()
        return row["slot"]

    def outcome_counts(self, start_slot, end_slot, bucket_seconds):
        return [
            (row["bucket"], row["series"], row["outcome"], row["count"])
            for row in self.db.execute(
                "SELECT (slot / ?) * ? AS bucket, series, outcome, COUNT(*) AS count FROM samples "
                "WHERE slot >= ? AND slot < ? GROUP BY bucket, series, outcome",
                (bucket_seconds, bucket_seconds, start_slot, end_slot),
            )
        ]

    def outcome_reasons(self, start_slot, end_slot, bucket_seconds):
        """Failure and recorded-missing reasons per bucket, for explaining history cells."""
        return [
            (row["bucket"], row["series"], row["outcome"], row["reason"], row["count"])
            for row in self.db.execute(
                "SELECT (slot / ?) * ? AS bucket, series, outcome, reason, COUNT(*) AS count "
                "FROM samples WHERE slot >= ? AND slot < ? AND outcome != 'success' "
                "GROUP BY bucket, series, outcome, reason",
                (bucket_seconds, bucket_seconds, start_slot, end_slot),
            )
        ]

    def elapsed(self, start_slot, end_slot):
        """Recorded request times of settled checks, for the response-time charts."""
        return [
            (row["slot"], row["series"], row["outcome"], row["elapsed_ms"])
            for row in self.db.execute(
                "SELECT slot, series, outcome, elapsed_ms FROM samples "
                "WHERE slot >= ? AND slot < ? AND outcome != 'missing'",
                (start_slot, end_slot),
            )
        ]

    def latest_release(self, since_slot):
        row = self.db.execute(
            "SELECT version, commit_sha FROM samples WHERE outcome = 'success' "
            "AND version IS NOT NULL AND slot >= ? ORDER BY slot DESC LIMIT 1",
            (since_slot,),
        ).fetchone()
        return {"version": row["version"], "commit": row["commit_sha"]} if row else None

    def events(self, kind=None):
        query, values = "SELECT * FROM events", ()
        if kind is not None:
            query, values = query + " WHERE kind = ?", (kind,)
        return [dict(row) for row in self.db.execute(query + " ORDER BY id", values)]
