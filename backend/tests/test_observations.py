import json

import pytest

from sudo_mirror.config import Settings
from sudo_mirror.database import connect, initialize
from sudo_mirror.metrics import MetricsSettings, collect_metrics
from sudo_mirror.observations import save_metrics, save_packages
from sudo_mirror.status import build_status
from sudo_mirror.package_policy import DEBIAN11_RETAINED_FROM


def test_collected_metrics_persist_across_reopen_then_expire_to_null(db_path, tmp_path):
    nginx = tmp_path / "download.log"
    nginx.write_text("2026-10-02T00:00:00+00:00 GET 206 100 0.2\n")
    acng = tmp_path / "acng.log"
    now = 1790899200
    acng.write_text(f"{now}|I|100\n{now}|O|100\n{now}|O|100\n")
    snapshot = collect_metrics(MetricsSettings(nginx_logs=(nginx,), acng_logs=(acng,)), now=now + 1)
    save_metrics(db_path, snapshot)
    initialize(db_path)
    settings = Settings(db_path)
    fresh = build_status(settings, now=now + 2)
    assert fresh["stats"]["download_bytes"] == 100
    assert fresh["stats"]["cache_hit_ratio"] == 0.5
    assert (
        fresh["metrics"]["sources"]["acng"]["cache_hit_ratio_basis"]
        == "acng_log_request_efficiency_estimate"
    )
    assert str(tmp_path) not in json.dumps(fresh)
    stale = build_status(settings, now=now + 182)
    assert stale["stats"]["download_bytes"] is None
    assert stale["stats"]["cache_hit_ratio"] is None
    assert stale["metrics"]["state"] == "stale"
    assert stale["metrics"]["sources"]["nginx"]["requests"] is None


def test_package_observations_are_atomic_complete_and_freshness_bounded(db_path):
    with connect(db_path, readonly=True) as connection:
        ids = [row[0] for row in connection.execute("SELECT id FROM packages")]
    rows = [
        {
            "id": value,
            "health": "available",
            "last_check": 1000,
            "provenance": "runtime",
            "description": "Signed metadata sampled.",
            "base_url": "https://mirror.example/debian/",
            "checks": [],
        }
        for value in ids
    ]
    with pytest.raises(ValueError):
        save_packages(db_path, rows[:-1], observed_at=1000)
    assert {item["health"] for item in build_status(Settings(db_path), now=1001)["packages"]} == {
        "not_configured"
    }
    save_packages(db_path, rows, observed_at=1000)
    fresh = build_status(Settings(db_path), now=1001)
    assert fresh["summary"]["package_state"] == "available"
    debian11 = next(row for row in fresh["packages"] if row["id"] == "debian-11-amd64")
    assert "2026-08-31" in debian11["description"]
    stale = build_status(Settings(db_path), now=1901)
    assert {item["health"] for item in stale["packages"]} == {"unknown"}


def test_support_lifecycle_does_not_claim_service_health_or_current_security_updates(db_path):
    before = build_status(Settings(db_path), now=DEBIAN11_RETAINED_FROM - 1)
    after = build_status(Settings(db_path), now=DEBIAN11_RETAINED_FROM)
    old = next(row for row in before["packages"] if row["id"] == "debian-11-amd64")
    retained = next(row for row in after["packages"] if row["id"] == "debian-11-amd64")
    assert old["metadata_policy"] == "standard"
    assert old["security_support_ended_on"] is None
    assert retained["metadata_policy"] == "retained_archive"
    assert retained["security_support_ended_on"] == "2026-08-31"
    assert "official security updates have stopped" in retained["support_notice"]
    assert retained["health"] == "not_configured"
    assert all(
        row["metadata_policy"] == "standard" and row["security_support_ended_on"] is None
        for row in after["packages"]
        if row["id"] != "debian-11-amd64"
    )
