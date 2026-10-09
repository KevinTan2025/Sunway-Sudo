from sudo_mirror.alerts import AlertStore
from sudo_mirror.config import Settings
from sudo_mirror.database import connect, transaction
from sudo_mirror.monitor import Monitor, StorageThresholds
from sudo_mirror.queue import Queue
from sudo_mirror.status import build_status
import json
import os
from pathlib import Path
import pytest

RELEASE = "ubuntu-24.04-desktop-amd64"


def test_unconfigured_monitor_inputs_never_create_fake_faults_or_recovery(db_path):
    monitor = Monitor(db_path)
    monitor.synchronization(observed_at=100)
    monitor.service("not-configured.service", None, observed_at=100)
    monitor.storage(total_bytes=None, free_bytes=None, observed_at=100)
    assert AlertStore(db_path).public_list()["alerts"] == []
    assert build_status(Settings(db_path), now=100)["stats"]["storage_total_bytes"] is None


def test_service_failure_unknown_and_recovery_are_distinct(db_path):
    monitor = Monitor(db_path)
    alert_id = monitor.service("sudo-alert-drill.service", False, observed_at=100)
    monitor.service("sudo-alert-drill.service", None, observed_at=110)
    alert = AlertStore(db_path).public_list()["alerts"][0]
    assert alert["id"] == alert_id
    assert alert["state"] == "open"
    assert alert["provenance"] == "runtime"
    assert "sudo-alert-drill.service" in alert["message"]
    monitor.service("sudo-alert-drill.service", True, observed_at=120)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "resolved"


def test_storage_uses_measured_bytes_and_only_fresh_runtime_values_are_public(db_path):
    monitor = Monitor(db_path)
    thresholds = StorageThresholds(min_free_bytes=100, min_free_ratio=0.10)
    monitor.storage(total_bytes=10000, free_bytes=900, thresholds=thresholds, observed_at=100)
    alert = AlertStore(db_path).public_list()["alerts"][0]
    assert alert["severity"] == "warning"
    assert build_status(Settings(db_path), now=101)["stats"]["storage_free_bytes"] == 900
    assert build_status(Settings(db_path), now=281)["stats"]["storage_free_bytes"] is None
    monitor.storage(total_bytes=10000, free_bytes=50, thresholds=thresholds, observed_at=110)
    assert AlertStore(db_path).public_list()["alerts"][0]["severity"] == "critical"
    monitor.storage(total_bytes=None, free_bytes=None, thresholds=thresholds, observed_at=120)
    assert build_status(Settings(db_path), now=121)["stats"]["storage_free_bytes"] is None
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"
    monitor.storage(total_bytes=10000, free_bytes=1500, thresholds=thresholds, observed_at=130)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "resolved"


def test_fixture_storage_is_never_reported_as_runtime_capacity(db_path):
    Monitor(db_path).storage(
        total_bytes=10000, free_bytes=9000, provenance="fixture", observed_at=100
    )
    assert build_status(Settings(db_path), now=101)["stats"]["storage_total_bytes"] is None


def test_sync_failure_requires_verified_matching_publication_to_resolve(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=100)
    job = queue.claim("worker", now=101)
    queue.fail(job["id"], job["lease_token"], "fixture error", now=102)
    monitor = Monitor(db_path)
    monitor.synchronization(observed_at=103)
    alert = AlertStore(db_path).public_list()["alerts"][0]
    assert alert["code"] == "synchronization_failed"
    assert alert["severity"] == "warning"
    assert alert["provenance"] == "fixture"
    with transaction(db_path) as connection:
        connection.execute("UPDATE releases SET state='UP_TO_DATE' WHERE id=?", (RELEASE,))
    monitor.synchronization(observed_at=104)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"
    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE releases SET verified_at=105, published_at=106, published_fingerprint=? WHERE id=?",
            ("a" * 64, RELEASE),
        )
    monitor.synchronization(observed_at=107)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "resolved"


def test_duplicate_metadata_does_not_postpone_four_hour_delay(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=100)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=3700)
    with connect(db_path, readonly=True) as connection:
        assert (
            connection.execute(
                "SELECT detected_at FROM releases WHERE id=?", (RELEASE,)
            ).fetchone()[0]
            == 100
        )
    monitor = Monitor(db_path)
    monitor.synchronization(observed_at=14499)
    assert AlertStore(db_path).public_list()["alerts"] == []
    monitor.synchronization(observed_at=14500)
    assert AlertStore(db_path).public_list()["alerts"][0]["code"] == "publication_delayed"


def test_two_failed_upstream_checks_alert_but_unknown_does_not_clear(db_path):
    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE releases SET consecutive_check_failures=2 WHERE id=?", (RELEASE,)
        )
    monitor = Monitor(db_path)
    monitor.synchronization(observed_at=100)
    alert = AlertStore(db_path).public_list()["alerts"][0]
    assert alert["code"] == "upstream_check_failed"
    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE releases SET consecutive_check_failures=0 WHERE id=?", (RELEASE,)
        )
    monitor.synchronization(observed_at=110)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"
    with transaction(db_path) as connection:
        connection.execute("UPDATE releases SET last_successful_check=119 WHERE id=?", (RELEASE,))
    monitor.synchronization(observed_at=120)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "resolved"


def test_explicit_local_disk_collection_reports_real_filesystem_measurement(db_path):
    monitor = Monitor(db_path)
    result = monitor.collect_once(disk_path=db_path.parent, thresholds=StorageThresholds(0, 0))
    assert result["collected"] == {"storage": "observed"}
    stats = build_status(Settings(db_path))["stats"]
    assert stats["storage_total_bytes"] > 0
    assert 0 <= stats["storage_free_bytes"] <= stats["storage_total_bytes"]


def test_sync_rule_reads_restored_active_job_instead_of_newest_historical_id(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=100)
    queue.enqueue(RELEASE, "b" * 64, provenance="fixture", now=101)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=102)
    restored = queue.claim("worker", now=103)
    queue.fail(restored["id"], restored["lease_token"], "fixture failure", now=104)
    Monitor(db_path).synchronization(observed_at=105)
    alert = AlertStore(db_path).public_list()["alerts"][0]
    assert alert["code"] == "synchronization_failed"
    assert alert["state"] == "open"


def test_disabled_discovery_does_not_create_a_publication_delay_alert(db_path):
    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE releases SET observed_fingerprint=?,detected_at=100,last_successful_check=14500,"
            "warning_code='transfer_not_enabled',transfer_enabled=0 WHERE id=?",
            ("a" * 64, RELEASE),
        )
    Monitor(db_path).synchronization(observed_at=14501)
    assert AlertStore(db_path).public_list()["alerts"] == []


def test_two_missed_hourly_runs_alert_from_age_without_failure_counter(db_path):
    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE releases SET last_successful_check=100,consecutive_check_failures=0 WHERE id=?",
            (RELEASE,),
        )
    monitor = Monitor(db_path)
    monitor.synchronization(observed_at=7299)
    assert AlertStore(db_path).public_list()["alerts"] == []
    monitor.synchronization(observed_at=7300)
    alert = AlertStore(db_path).public_list()["alerts"][0]
    assert alert["code"] == "upstream_check_failed" and alert["state"] == "open"
    with transaction(db_path) as connection:
        connection.execute("UPDATE releases SET last_successful_check=7400 WHERE id=?", (RELEASE,))
    monitor.synchronization(observed_at=7401)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "resolved"


def test_storage_targets_are_independent_labeled_and_paths_remain_private(db_path):
    limits = StorageThresholds(2**63, 0)
    result = Monitor(db_path).collect_once(
        disk_path=db_path.parent,
        thresholds=limits,
        system_disk_path=db_path.parent,
        system_thresholds=limits,
        apt_disk_path=db_path.parent,
        apt_thresholds=limits,
    )
    assert result["collected"] == {
        "storage": "observed",
        "system-storage": "observed",
        "apt-cache": "observed",
    }
    alerts = AlertStore(db_path).public_list()["alerts"]
    assert len(alerts) == 3
    assert len({row["fingerprint"] for row in alerts}) == 3
    assert {row["message"].split(" is below")[0] for row in alerts} == {
        "ISO mirror storage",
        "System storage",
        "APT cache storage",
    }
    assert str(db_path.parent) not in json.dumps(alerts)
    assert build_status(Settings(db_path))["stats"]["storage_total_bytes"] > 0
    with pytest.raises(ValueError):
        Monitor(db_path).storage(total_bytes=100, free_bytes=50, subject="/private/path")


def test_other_storage_targets_never_replace_public_mirror_capacity(db_path):
    monitor = Monitor(db_path)
    monitor.storage(total_bytes=1000, free_bytes=800, observed_at=100)
    monitor.storage(total_bytes=2000, free_bytes=1500, observed_at=101, subject="system-storage")
    monitor.storage(total_bytes=3000, free_bytes=2500, observed_at=101, subject="apt-cache")
    stats = build_status(Settings(db_path), now=102)["stats"]
    assert stats["storage_total_bytes"] == 1000 and stats["storage_free_bytes"] == 800


def test_required_mount_loss_never_measures_parent_space_and_raises_separate_alert(
    db_path, monkeypatch
):
    import sudo_mirror.monitor as module

    monkeypatch.setattr(
        module.shutil,
        "disk_usage",
        lambda _: pytest.fail("Must not read fallback filesystem capacity"),
    )
    result = Monitor(db_path).collect_once(disk_path=db_path.parent, disk_require_mount=True)
    assert result["collected"]["storage"] == "unavailable"
    alerts = AlertStore(db_path).public_list()["alerts"]
    assert len(alerts) == 1 and alerts[0]["code"] == "storage_unavailable"
    assert alerts[0]["severity"] == "critical" and "Restore" in alerts[0]["message"]
    assert str(db_path.parent) not in json.dumps(alerts)
    assert (
        build_status(Settings(db_path, iso_storage_required=True))["stats"]["storage_free_bytes"]
        is None
    )


def _published_catalog(db_path):
    origin = "https://dev.sudo.kevin.moe"
    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE packages SET health='available',last_check=100,base_url=?",
            (origin + "/debian/",),
        )
        connection.execute(
            "UPDATE releases SET state='UP_TO_DATE',download_url=?,checksum_url=?,signature_url=?,"
            "published_at=99,verified_at=98,published_fingerprint=?,bytes=100 WHERE id=?",
            (
                origin + "/image.iso",
                origin + "/SHA256SUMS",
                origin + "/SHA256SUMS.gpg",
                "a" * 64,
                RELEASE,
            ),
        )
    return Settings(
        db_path, public_base_url=origin, iso_storage_required=True, apt_storage_required=True
    )


def test_required_mounts_fail_closed_when_never_observed_without_destroying_publications(db_path):
    settings = _published_catalog(db_path)
    status = build_status(settings, now=101)
    release = next(row for row in status["releases"] if row["id"] == RELEASE)
    assert release["state"] == "unknown" and "missing or stale" in release["warning"]
    assert all(release[key] is None for key in ("download_url", "checksum_url", "signature_url"))
    assert {row["health"] for row in status["packages"]} == {"unavailable"}
    with connect(db_path, readonly=True) as connection:
        stored = connection.execute("SELECT * FROM releases WHERE id=?", (RELEASE,)).fetchone()
        assert stored["state"] == "UP_TO_DATE" and stored["download_url"].endswith("image.iso")
        assert stored["published_fingerprint"] == "a" * 64 and stored["verified_at"] == 98


def test_mount_loss_and_recovery_are_independent_from_other_target_and_low_space(db_path):
    settings = _published_catalog(db_path)
    monitor = Monitor(db_path)
    monitor.storage(
        total_bytes=1000, free_bytes=1, thresholds=StorageThresholds(50, 0), observed_at=100
    )
    monitor.storage_mount("mirror-storage", True, observed_at=100)
    monitor.storage_mount("apt-cache", True, observed_at=100)
    assert build_status(settings, now=101)["summary"]["package_state"] == "available"
    monitor.storage_mount("mirror-storage", False, observed_at=102)
    monitor.storage(total_bytes=None, free_bytes=None, observed_at=102)
    status = build_status(settings, now=103)
    assert status["summary"]["package_state"] == "available"
    assert all(row["download_url"] is None for row in status["releases"])
    assert {row["code"] for row in status["alerts"] if not row["resolved"]} == {
        "disk_low",
        "storage_unavailable",
    }
    monitor.storage_mount("mirror-storage", True, observed_at=104)
    monitor.storage_mount("apt-cache", False, observed_at=104)
    status = build_status(settings, now=105)
    release = next(row for row in status["releases"] if row["id"] == RELEASE)
    assert release["state"] == "UP_TO_DATE" and release["download_url"].endswith("image.iso")
    assert {row["health"] for row in status["packages"]} == {"unavailable"}
    mount_alerts = [row for row in status["alerts"] if row["code"] == "storage_unavailable"]
    assert len(mount_alerts) == 2 and sum(row["resolved"] for row in mount_alerts) == 1
    monitor.storage_mount("apt-cache", True, observed_at=106)
    assert build_status(settings, now=107)["summary"]["package_state"] == "available"
    assert all(
        row["resolved"]
        for row in AlertStore(db_path).public_list()["alerts"]
        if row["code"] == "storage_unavailable"
    )


@pytest.mark.parametrize("stamp", [99, 281])
def test_future_or_stale_mount_success_does_not_advertise_stored_downloads(db_path, stamp):
    settings = _published_catalog(db_path)
    Monitor(db_path).storage_mount("mirror-storage", True, observed_at=100)
    Monitor(db_path).storage_mount("apt-cache", True, observed_at=100)
    status = build_status(settings, now=stamp)
    assert all(row["download_url"] is None for row in status["releases"])
    assert {row["health"] for row in status["packages"]} == {"unavailable"}


def test_unknown_or_restored_mount_observation_does_not_recover_false_health(db_path):
    settings = _published_catalog(db_path)
    monitor = Monitor(db_path)
    monitor.storage_mount("mirror-storage", False, observed_at=100)
    monitor.storage_mount("mirror-storage", None, observed_at=101)
    status = build_status(settings, now=102)
    assert all(row["download_url"] is None for row in status["releases"])
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"
    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE monitor_observations SET provenance='unobserved',outcome='healthy'"
        )
    assert all(row["download_url"] is None for row in build_status(settings, now=102)["releases"])


def test_required_paths_are_validated_before_any_observation(db_path):
    with pytest.raises(ValueError):
        Monitor(db_path).collect_once(disk_require_mount=True)
    with pytest.raises(ValueError):
        Monitor(db_path).collect_once(apt_disk_require_mount=True)
    with pytest.raises(ValueError):
        Monitor(db_path).collect_once(disk_path=db_path.parent, disk_require_mount=1)


@pytest.mark.skipif(os.name != "posix", reason="Actual Linux mount descriptor/statvfs boundary")
def test_actual_mount_descriptor_and_symlink_boundary(tmp_path, monkeypatch):
    import sudo_mirror.monitor as module

    total, free = module.required_mount_usage(Path("/"))
    assert total > 0 and 0 <= free <= total
    linked = tmp_path / "linked-root"
    linked.symlink_to("/", target_is_directory=True)
    with pytest.raises(OSError):
        module.required_mount_usage(linked)
    with pytest.raises(OSError):
        module.required_mount_usage(linked / "tmp")
    observations = iter([True, False])
    monkeypatch.setattr(Path, "is_mount", lambda _: next(observations))
    with pytest.raises(OSError):
        module.required_mount_usage(Path("/"))


def test_storage_flags_are_explicit_and_default_to_unconfigured(monkeypatch, db_path):
    for name in ("SUDO_ISO_STORAGE_REQUIRED", "SUDO_APT_STORAGE_REQUIRED"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings.from_env()
    assert settings.iso_storage_required is False and settings.apt_storage_required is False
    monkeypatch.setenv("SUDO_ISO_STORAGE_REQUIRED", "1")
    assert (
        Settings.from_env().iso_storage_required is True
        and Settings.from_env().apt_storage_required is False
    )
    monkeypatch.setenv("SUDO_APT_STORAGE_REQUIRED", "1")
    assert Settings.from_env().apt_storage_required is True
    monkeypatch.setenv("SUDO_APT_STORAGE_REQUIRED", "yes")
    with pytest.raises(ValueError):
        Settings.from_env()
    with pytest.raises(ValueError):
        Settings(db_path, iso_storage_required="1")


@pytest.mark.parametrize("target,explicit", [("iso", False), ("apt", False), ("iso", True)])
def test_monitor_cli_honors_environment_or_explicit_mount_requirement(
    db_path, monkeypatch, capsys, target, explicit
):
    import sys
    from sudo_mirror.cli import main
    from sudo_mirror import sync_timing

    observations = []

    def collect_schedules(path):
        observations.append(path)
        return {"packages": "observed", "iso": "unavailable"}

    monkeypatch.setattr(sync_timing, "collect_schedules", collect_schedules)

    monkeypatch.setenv("SUDO_DB_PATH", str(db_path))
    monkeypatch.setenv(
        "SUDO_ISO_STORAGE_REQUIRED", "1" if target == "iso" and not explicit else "0"
    )
    monkeypatch.setenv("SUDO_APT_STORAGE_REQUIRED", "1" if target == "apt" else "0")
    argument = "--disk-path" if target == "iso" else "--apt-disk-path"
    argv = ["sudo-mirror", "monitor", "once", argument, str(db_path.parent)]
    if explicit:
        argv.append("--disk-require-mount")
    monkeypatch.setattr(sys, "argv", argv)
    assert main() == 0
    value = json.loads(capsys.readouterr().out)
    assert observations == [db_path]
    assert value["collected"] == {
        "storage" if target == "iso" else "apt-cache": "unavailable",
        "sync-schedules": {"packages": "observed", "iso": "unavailable"},
    }
    assert AlertStore(db_path).public_list()["alerts"][0]["code"] == "storage_unavailable"
