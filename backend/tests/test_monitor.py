from sudo_mirror.alerts import AlertStore
from sudo_mirror.config import Settings
from sudo_mirror.database import connect, transaction
from sudo_mirror.monitor import Monitor, StorageThresholds
from sudo_mirror.queue import Queue
from sudo_mirror.status import build_status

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
    Monitor(db_path).storage(total_bytes=10000, free_bytes=9000, provenance="fixture", observed_at=100)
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
        connection.execute("UPDATE releases SET verified_at=105, published_at=106, published_fingerprint=? WHERE id=?", ("a" * 64, RELEASE))
    monitor.synchronization(observed_at=107)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "resolved"


def test_duplicate_metadata_does_not_postpone_four_hour_delay(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=100)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=3700)
    with connect(db_path, readonly=True) as connection:
        assert connection.execute("SELECT detected_at FROM releases WHERE id=?", (RELEASE,)).fetchone()[0] == 100
    monitor = Monitor(db_path)
    monitor.synchronization(observed_at=14499)
    assert AlertStore(db_path).public_list()["alerts"] == []
    monitor.synchronization(observed_at=14500)
    assert AlertStore(db_path).public_list()["alerts"][0]["code"] == "publication_delayed"


def test_two_failed_upstream_checks_alert_but_unknown_does_not_clear(db_path):
    with transaction(db_path) as connection:
        connection.execute("UPDATE releases SET consecutive_check_failures=2 WHERE id=?", (RELEASE,))
    monitor = Monitor(db_path)
    monitor.synchronization(observed_at=100)
    alert = AlertStore(db_path).public_list()["alerts"][0]
    assert alert["code"] == "upstream_check_failed"
    with transaction(db_path) as connection:
        connection.execute("UPDATE releases SET consecutive_check_failures=0 WHERE id=?", (RELEASE,))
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
