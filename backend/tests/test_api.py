from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient

from sudo_mirror.api import create_app
from sudo_mirror.config import Settings
from sudo_mirror.database import connect, initialize, transaction
from sudo_mirror.queue import Queue


def client_for(path: Path) -> TestClient:
    return TestClient(
        create_app(
            Settings(
                path,
                version="0.1.0-dev.1",
                commit="abc1234",
                public_base_url="https://dev.sudo.kevin.moe",
            )
        )
    )


def test_initial_catalog_is_complete_but_not_healthy(db_path):
    with client_for(db_path) as client:
        response = client.get("/api/v1/status")
        assert response.status_code == 200
        body = response.json()
        assert body["version"] == {"version": "0.1.0-dev.1", "commit": "abc1234"}
        assert body["environment"] == "development"
        assert body["generated_at"].endswith("Z")
        assert len(body["packages"]) == 6
        assert len(body["releases"]) == 9
        assert {item["version"] for item in body["packages"] if item["name"] == "Ubuntu"} == {
            "22.04",
            "24.04",
            "26.04",
        }
        assert {
            item["variant"] for item in body["releases"] if item["distribution"] == "Debian"
        } == {"dvd-1"}
        assert {item["state"] for item in body["releases"]} == {"not_configured"}
        assert {item["provenance"] for item in body["releases"]} == {"unobserved"}
        assert body["summary"] == {"package_state": "not_configured", "iso_state": "not_configured"}
        assert all(value is None for value in body["stats"].values())
        assert body["alerts"] == []
        assert all(
            item["published_at"] is None and item["download_url"] is None
            for item in body["releases"]
        )
        assert client.get("/api/v1/version").json()["commit"] == "abc1234"


def test_liveness_is_distinct_from_readiness_and_missing_db_is_not_created(tmp_path):
    path = tmp_path / "missing.sqlite3"
    with client_for(path) as client:
        assert client.get("/healthz").json() == {"status": "alive"}
        assert client.get("/readyz").status_code == 503
        result = client.get("/api/v1/status")
        assert result.status_code == 503
        assert str(path) not in result.text
    assert not path.exists()


def test_schema_mismatch_is_not_ready_or_rewritten(db_path):
    with connect(db_path) as connection:
        connection.execute("PRAGMA user_version = 99")
    with client_for(db_path) as client:
        assert client.get("/readyz").status_code == 503
        assert client.get("/api/v1/status").status_code == 503
    with connect(db_path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 99


def test_queue_state_is_real_and_private_diagnostics_are_not_public(db_path):
    queue = Queue(db_path)
    queue.enqueue("ubuntu-24.04-desktop-amd64", "a" * 64, provenance="fixture", now=1000)
    job = queue.claim("worker-private-identifier", now=1001)
    queue.fail(
        job["id"], job["lease_token"], "secret-token at /root/private client 192.0.2.1", now=1002
    )
    with client_for(db_path) as client:
        result = client.get("/api/v1/status")
        body = result.json()
        release = next(
            item for item in body["releases"] if item["id"] == "ubuntu-24.04-desktop-amd64"
        )
        assert release["state"] == "RETRY_SCHEDULED"
        assert release["provenance"] == "fixture"
        assert release["published_at"] is None
        assert release["download_url"] is None
        assert "retry" in release["warning"]
        for private in (
            "secret-token",
            "/root/private",
            "192.0.2.1",
            "lease_token",
            "worker-private",
        ):
            assert private not in result.text


def test_alerts_are_read_from_sqlite_without_internal_details(db_path):
    with transaction(db_path) as connection:
        connection.execute(
            "INSERT INTO alerts (fingerprint, severity, code, first_seen, last_seen, details) VALUES (?, ?, ?, ?, ?, ?)",
            (
                "integrity:fixture",
                "critical",
                "integrity_failed",
                1000,
                1100,
                "private traceback /srv/mirror/staging/token",
            ),
        )
    with client_for(db_path) as client:
        response = client.get("/api/v1/status")
        alert = response.json()["alerts"][0]
        assert alert["severity"] == "critical"
        assert alert["resolved"] is False
        assert alert["first_seen"].endswith("Z")
        assert "private traceback" not in response.text
        assert "/srv/mirror" not in response.text


def test_unconfigured_and_private_urls_are_not_advertised(db_path):
    with transaction(db_path) as connection:
        connection.execute("UPDATE releases SET download_url = 'http://127.0.0.1/private'")
        connection.execute(
            "UPDATE packages SET base_url = 'https://user:secret@dev.sudo.kevin.moe/ubuntu'"
        )
    with client_for(db_path) as client:
        body = client.get("/api/v1/status").json()
        assert all(item["download_url"] is None for item in body["releases"])
        assert all(item["base_url"] is None for item in body["packages"])


def test_no_public_write_routes_or_debug_documentation(db_path):
    with client_for(db_path) as client:
        for path in ("/api/v1/status", "/api/v1/version", "/healthz", "/readyz"):
            assert client.post(path, json={"state": "UP_TO_DATE"}).status_code == 405
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404


def test_init_is_idempotent_and_preserves_real_state(db_path):
    with transaction(db_path) as connection:
        connection.execute("UPDATE packages SET health = 'degraded' WHERE id = 'debian-13-amd64'")
    initialize(db_path)
    with connect(db_path, readonly=True) as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM releases").fetchone()[0] == 9
        assert (
            connection.execute("SELECT health FROM packages WHERE id='debian-13-amd64'").fetchone()[
                0
            ]
            == "degraded"
        )


def test_foreign_keys_prevent_orphan_work(db_path):
    with connect(db_path) as connection:
        try:
            connection.execute(
                "INSERT INTO jobs (release_id, fingerprint, provenance, state, queued_at, available_at) VALUES ('missing', 'x', 'fixture', 'queued', 1, 1)"
            )
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("Orphan job was accepted")
