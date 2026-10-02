from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Barrier

import pytest

from sudo_mirror.database import connect
from sudo_mirror.queue import LeaseLost, Queue, RETRY_DELAYS

RELEASE = "ubuntu-24.04-desktop-amd64"
OTHER = "debian-13-dvd-1-amd64"


def test_release_and_fingerprint_are_deduplicated_across_connections(db_path):
    first = Queue(db_path).enqueue(RELEASE, "a" * 64, provenance="fixture", now=10)
    duplicate = Queue(db_path).enqueue(RELEASE, "a" * 64, provenance="fixture", now=11)
    other = Queue(db_path).enqueue(OTHER, "a" * 64, provenance="fixture", now=12)
    assert duplicate.job_id == first.job_id
    assert duplicate.disposition == "deduplicated"
    assert other.job_id != first.job_id
    assert len(Queue(db_path).list_jobs()) == 2


def test_simultaneous_sqlite_claims_allow_only_one_global_worker(db_path):
    Queue(db_path).enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    Queue(db_path).enqueue(OTHER, "b" * 64, provenance="fixture", now=1)
    barrier = Barrier(8)

    def claim(index):
        barrier.wait()
        return Queue(db_path).claim(f"worker-{index}", now=2)

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(claim, range(8)))
    assert sum(result is not None for result in results) == 1
    assert [job["state"] for job in Queue(db_path).list_jobs()].count("running") == 1
    winner = next(result for result in results if result)
    Queue(db_path).complete(winner["id"], winner["lease_token"], now=3)
    assert Queue(db_path).claim("next-worker", now=4) is not None


def test_running_changes_coalesce_only_the_latest_followup(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    first = queue.claim("worker", now=2)
    for stamp, fingerprint in enumerate(("b", "c", "d"), start=3):
        assert (
            queue.enqueue(RELEASE, fingerprint * 64, provenance="fixture", now=stamp).disposition
            == "coalesced"
        )
    assert len(queue.list_jobs()) == 1
    with connect(db_path, readonly=True) as connection:
        row = connection.execute(
            "SELECT resync_required, pending_fingerprint FROM releases WHERE id = ?", (RELEASE,)
        ).fetchone()
        assert tuple(row) == (1, "d" * 64)
    queue.complete(first["id"], first["lease_token"], now=6)
    jobs = queue.list_jobs()
    assert [(job["fingerprint"], job["state"]) for job in jobs] == [
        ("a" * 64, "succeeded"),
        ("d" * 64, "queued"),
    ]
    assert queue.claim("worker", now=7)["fingerprint"] == "d" * 64


def test_repeated_current_fingerprint_clears_obsolete_followup(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    job = queue.claim("worker", now=2)
    queue.enqueue(RELEASE, "b" * 64, provenance="fixture", now=3)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=4)
    queue.complete(job["id"], job["lease_token"], now=5)
    assert len(queue.list_jobs()) == 1
    assert queue.claim("worker", now=6) is None


def test_retry_schedule_exhausts_without_silent_success(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    now = 2
    for attempt in range(1, 6):
        job = queue.claim("worker", now=now)
        assert job["attempts"] == attempt
        queue.fail(job["id"], job["lease_token"], f"failure {attempt}", now=now + 1)
        persisted = queue.list_jobs()[0]
        if attempt <= 4:
            due = now + 1 + RETRY_DELAYS[attempt - 1]
            assert persisted["available_at"] == due
            assert persisted["state"] == "retry_wait"
            assert queue.claim("too-early", now=due - 1) is None
            now = due
        else:
            assert persisted["state"] == "failed"
            assert persisted["last_error"] == "failure 5"
            assert queue.claim("worker", now=now + 99999) is None


def test_expired_lease_recovers_after_restart_and_fences_old_worker(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    old = queue.claim("old-process", lease_seconds=10, now=2)
    restarted = Queue(db_path)
    assert restarted.recover_expired(now=12) == 1
    assert restarted.recover_expired(now=13) == 0
    assert restarted.claim("new-process", now=311) is None
    replacement = restarted.claim("new-process", now=312)
    assert replacement["id"] == old["id"]
    assert replacement["lease_token"] != old["lease_token"]
    for operation in (restarted.complete, restarted.heartbeat):
        with pytest.raises(LeaseLost):
            operation(old["id"], old["lease_token"], now=313)
    restarted.complete(replacement["id"], replacement["lease_token"], now=313)


def test_heartbeat_extends_only_a_live_owned_lease(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    job = queue.claim("worker", lease_seconds=10, now=2)
    queue.heartbeat(job["id"], job["lease_token"], lease_seconds=20, now=11)
    assert queue.recover_expired(now=12) == 0
    assert queue.list_jobs()[0]["lease_expires_at"] == 31
    with pytest.raises(LeaseLost):
        queue.heartbeat(job["id"], job["lease_token"], now=31)
    assert queue.recover_expired(now=31) == 1


def test_pending_queue_and_resync_survive_a_fresh_python_process(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    queue.claim("process-before-restart", now=2)
    queue.enqueue(RELEASE, "b" * 64, provenance="fixture", now=3)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    environment["SUDO_DB_PATH"] = str(db_path)
    result = subprocess.run(
        [sys.executable, "-m", "sudo_mirror", "queue", "list"],
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    restored = json.loads(result.stdout)
    assert restored[0]["lease_owner"] == "process-before-restart"
    assert restored[0]["state"] == "running"
    with connect(db_path, readonly=True) as connection:
        assert (
            connection.execute(
                "SELECT pending_fingerprint FROM releases WHERE id = ?", (RELEASE,)
            ).fetchone()[0]
            == "b" * 64
        )


def test_latest_queued_metadata_supersedes_unstarted_work(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    queue.enqueue(RELEASE, "b" * 64, provenance="fixture", now=2)
    assert [job["state"] for job in queue.list_jobs()] == ["superseded", "queued"]
    assert queue.claim("worker", now=3)["fingerprint"] == "b" * 64


def test_finishing_a_job_does_not_invent_a_verified_publication(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    job = queue.claim("worker", now=2)
    queue.complete(job["id"], job["lease_token"], now=3)
    with connect(db_path, readonly=True) as connection:
        row = connection.execute(
            "SELECT state, published_at, download_url FROM releases WHERE id = ?", (RELEASE,)
        ).fetchone()
        assert tuple(row) == ("unknown", None, None)


def test_return_to_superseded_unstarted_fingerprint_reuses_existing_job(db_path):
    queue = Queue(db_path)
    original = queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    queue.enqueue(RELEASE, "b" * 64, provenance="fixture", now=2)
    restored = queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=3)
    assert restored.job_id == original.job_id
    assert restored.disposition == "requeued"
    assert len(queue.list_jobs()) == 2
    assert queue.claim("worker", now=4)["fingerprint"] == "a" * 64


def test_failed_obsolete_job_immediately_creates_only_the_latest_followup(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    job = queue.claim("worker", now=2)
    queue.enqueue(RELEASE, "b" * 64, provenance="fixture", now=3)
    queue.enqueue(RELEASE, "c" * 64, provenance="fixture", now=4)
    queue.fail(job["id"], job["lease_token"], "fixture error", now=5)
    assert [(job["fingerprint"], job["state"]) for job in queue.list_jobs()] == [
        ("a" * 64, "superseded"),
        ("c" * 64, "queued"),
    ]
    assert queue.claim("worker", now=6)["fingerprint"] == "c" * 64


def test_return_to_completed_fingerprint_requeues_with_attempt_history(db_path):
    queue = Queue(db_path)
    first = queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    job = queue.claim("worker", now=2)
    queue.complete(job["id"], job["lease_token"], now=3)
    queue.enqueue(RELEASE, "b" * 64, provenance="fixture", now=4)
    restored = queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=5)
    assert restored.job_id == first.job_id
    assert queue.claim("worker", now=6)["fingerprint"] == "a" * 64
    with connect(db_path, readonly=True) as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM job_attempts WHERE job_id=?", (first.job_id,)
            ).fetchone()[0]
            == 2
        )


def test_manual_retry_requires_exhausted_current_job_and_retains_failure_evidence(db_path):
    queue = Queue(db_path)
    first = queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    with pytest.raises(ValueError):
        queue.retry(first.job_id, now=2)
    now = 2
    for index in range(5):
        job = queue.claim("worker", now=now)
        queue.fail(job["id"], job["lease_token"], "failed", now=now + 1)
        now += 1 + (RETRY_DELAYS[index] if index < 4 else 1)
    assert queue.retry(first.job_id, now=now) == first.job_id
    assert queue.claim("worker", now=now)["attempts"] == 1
    with connect(db_path, readonly=True) as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM job_attempts WHERE outcome='failed'"
            ).fetchone()[0]
            == 5
        )


def test_superseded_fingerprint_can_become_latest_followup_of_running_job(db_path):
    queue = Queue(db_path)
    original = queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1)
    queue.enqueue(RELEASE, "b" * 64, provenance="fixture", now=2)
    running = queue.claim("worker", now=3)
    assert queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=4).disposition == "coalesced"
    queue.complete(running["id"], running["lease_token"], now=5)
    followup = queue.claim("worker", now=6)
    assert followup["id"] == original.job_id
    assert followup["fingerprint"] == "a" * 64
    assert len(queue.list_jobs()) == 2
