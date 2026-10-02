from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from threading import Barrier

import pytest

from sudo_mirror.alerts import AlertResolved, AlertStore
from sudo_mirror.database import SCHEMA_VERSION, connect, initialize, ready


def observe(store, outcome, now, **kwargs):
    return store.observe(
        code="service_unavailable",
        subject="sudo-api.service",
        outcome=outcome,
        provenance="fixture",
        observed_at=now,
        **kwargs,
    )


def test_alert_lifecycle_is_deduplicated_acknowledged_and_reopened(db_path):
    store = AlertStore(db_path)
    assert observe(store, "healthy", 90) is None
    alert_id = observe(store, "unhealthy", 100)
    assert observe(store, "unhealthy", 110) == alert_id
    acknowledged = store.acknowledge(alert_id, actor="operator", now=120)
    assert acknowledged["state"] == "acknowledged"
    assert acknowledged["resolved"] is False
    assert (
        store.acknowledge(alert_id, actor="other-operator", now=125)["acknowledged_at"]
        == acknowledged["acknowledged_at"]
    )
    observe(store, "unhealthy", 130)
    observe(store, "unknown", 140)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "acknowledged"
    observe(store, "healthy", 150)
    recovered = AlertStore(db_path).public_list()["alerts"][0]
    assert recovered["state"] == "resolved"
    assert recovered["occurrences"] == 3
    with pytest.raises(AlertResolved):
        store.acknowledge(alert_id, actor="operator", now=151)
    observe(store, "healthy", 160)
    assert observe(store, "unhealthy", 170) == alert_id
    reopened = AlertStore(db_path).public_list()["alerts"][0]
    assert reopened["state"] == "open"
    assert reopened["acknowledged_at"] is None
    assert reopened["resolved_at"] is None
    assert reopened["reopened_count"] == 1
    assert reopened["occurrences"] == 4
    assert reopened["first_seen"] == recovered["first_seen"]
    assert "acknowledged_by" not in reopened
    with connect(db_path, readonly=True) as connection:
        assert [
            row[0] for row in connection.execute("SELECT event FROM alert_events ORDER BY id")
        ] == ["raised", "acknowledged", "resolved", "reopened"]


def test_severity_escalation_requires_a_new_acknowledgement(db_path):
    store = AlertStore(db_path)
    alert_id = observe(store, "unhealthy", 100, severity="warning")
    store.acknowledge(alert_id, actor="operator", now=101)
    observe(store, "unhealthy", 102, severity="critical")
    alert = store.public_list()["alerts"][0]
    assert alert["state"] == "open"
    assert alert["severity"] == "critical"
    assert alert["reopened_count"] == 0
    with connect(db_path, readonly=True) as connection:
        assert (
            connection.execute(
                "SELECT event FROM alert_events ORDER BY id DESC LIMIT 1"
            ).fetchone()[0]
            == "escalated"
        )


def test_stale_or_duplicate_observations_do_not_undo_newer_evidence(db_path):
    store = AlertStore(db_path)
    observe(store, "unhealthy", 100)
    observe(store, "healthy", 99)
    observe(store, "unhealthy", 100)
    observe(store, "unknown", 105)
    observe(store, "healthy", 104)
    alert = store.public_list()["alerts"][0]
    assert alert["state"] == "open"
    assert alert["occurrences"] == 1
    observe(store, "healthy", 106)
    assert store.public_list()["alerts"][0]["state"] == "resolved"


def test_parallel_observers_create_one_persistent_incident(db_path):
    barrier = Barrier(8)

    def report(_):
        barrier.wait()
        return observe(AlertStore(db_path), "unhealthy", 100)

    with ThreadPoolExecutor(max_workers=8) as executor:
        identifiers = list(executor.map(report, range(8)))
    assert len(set(identifiers)) == 1
    assert len(AlertStore(db_path).public_list()["alerts"]) == 1
    with connect(db_path, readonly=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM alert_events").fetchone()[0] == 1


def test_fixture_recovery_cannot_resolve_a_runtime_incident(db_path):
    store = AlertStore(db_path)
    store.observe(
        code="disk_low",
        subject="mirror-storage",
        outcome="unhealthy",
        provenance="runtime",
        observed_at=100,
    )
    store.observe(
        code="disk_low",
        subject="mirror-storage",
        outcome="healthy",
        provenance="fixture",
        observed_at=110,
    )
    alert = store.public_list()["alerts"][0]
    assert alert["state"] == "open"
    assert alert["provenance"] == "runtime"


def test_alert_filters_and_counts_include_records_beyond_page_limit(db_path):
    store = AlertStore(db_path)
    for index in range(3):
        store.observe(
            code="service_unavailable",
            subject=f"test-{index}.service",
            outcome="unhealthy",
            observed_at=100,
        )
    store.acknowledge(1, actor="operator", now=110)
    store.observe(
        code="service_unavailable", subject="test-1.service", outcome="healthy", observed_at=120
    )
    data = store.public_list(limit=1)
    assert len(data["alerts"]) == 1
    assert data["counts"] == {"open": 1, "acknowledged": 1, "resolved": 1}
    assert store.public_list(state="acknowledged")["alerts"][0]["id"] == 1


def test_version_one_alert_migration_preserves_existing_evidence(tmp_path: Path):
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.executescript("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE,
                severity TEXT NOT NULL, code TEXT NOT NULL, release_id TEXT,
                first_seen REAL NOT NULL, last_seen REAL NOT NULL, resolved_at REAL, details TEXT
            );
            INSERT INTO alerts VALUES (17, 'legacy-fingerprint', 'critical', 'disk_low', NULL, 100, 200, NULL, 'private evidence');
            PRAGMA user_version = 1;
        """)
    initialize(path)
    initialize(path)
    assert ready(path)
    alert = AlertStore(path).public_list()["alerts"][0]
    assert alert["id"] == 17
    assert alert["state"] == "open"
    assert alert["provenance"] == "unobserved"
    assert "private evidence" not in str(alert)
    with connect(path, readonly=True) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert (
            connection.execute("SELECT details FROM alerts WHERE id=17").fetchone()[0]
            == "private evidence"
        )
