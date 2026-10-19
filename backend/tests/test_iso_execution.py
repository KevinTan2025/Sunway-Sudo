from dataclasses import asdict, replace
from hashlib import sha256
import os
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

import pytest

from sudo_mirror.database import connect, transaction
from sudo_mirror.iso.discovery import Discovery
from sudo_mirror.iso.publication import Publisher, verify_content
from sudo_mirror.iso.trust import IntegrityError
from sudo_mirror.iso.worker import IsoWorker
from sudo_mirror.iso.locks import exclusive_lock, LockBusy
from sudo_mirror.queue import LeaseLost, Queue
from iso_fixtures import FILENAME, RELEASE, signed_source


@pytest.fixture(autouse=True)
def importable_transfer_supervisor(monkeypatch):
    source = str(Path(__file__).resolve().parents[1] / "src")
    monkeypatch.setenv("PYTHONPATH", source + os.pathsep + os.environ.get("PYTHONPATH", ""))


def candidate(db_path):
    with connect(db_path, readonly=True) as connection:
        return dict(
            connection.execute(
                "SELECT c.*,r.distribution,r.version,r.variant FROM iso_candidates c JOIN releases r ON r.id=c.release_id "
                "ORDER BY c.checked_at DESC LIMIT 1"
            ).fetchone()
        )


def prepare_content(directory, fixture, item=None):
    directory.mkdir(parents=True)
    for name in (FILENAME, "SHA256SUMS", "SHA256SUMS.gpg"):
        shutil.copyfile(fixture["source"] / name, directory / name)
    if item is not None:
        (directory / "SHA256SUMS").write_bytes(item["manifest"])
        (directory / item["signature_name"]).write_bytes(item["signature"])
    return directory


def test_stream_verification_rejects_changed_bytes_and_public_metadata(db_path, tmp_path):
    with signed_source(tmp_path) as fixture:
        settings = fixture["settings"]
        Discovery(db_path, settings).check(RELEASE)
        content = prepare_content(tmp_path / "content", fixture)
        item = candidate(db_path)
        verify_content(item, content, settings, "Ubuntu", lambda: None, metadata=True)
        original = (content / FILENAME).read_bytes()
        (content / FILENAME).write_bytes(b"X" + original[1:])
        with pytest.raises(IntegrityError):
            verify_content(item, content, settings, "Ubuntu", lambda: None)
        (content / FILENAME).write_bytes(original)
        (content / "SHA256SUMS.gpg").write_bytes(b"changed")
        with pytest.raises(IntegrityError):
            verify_content(item, content, settings, "Ubuntu", lambda: None, metadata=True)


def test_runtime_directories_cannot_nest_publication_under_cleanup_root(db_path, tmp_path):
    with signed_source(tmp_path) as fixture:
        settings = fixture["settings"]
        unsafe = replace(settings, published_root=settings.staging_root / "published")
        with pytest.raises(IntegrityError):
            IsoWorker(db_path, unsafe)._paths()


@pytest.mark.skipif(os.name != "posix", reason="Atomic directory publication requires Linux")
def test_publication_preserves_previous_and_reconciles_interrupted_database_commit(
    db_path, tmp_path, monkeypatch
):
    with signed_source(tmp_path) as fixture:
        settings = fixture["settings"]
        IsoWorker(db_path, settings)._paths()
        discovery = Discovery(db_path, settings)
        discovery.check(RELEASE)
        first = Queue(db_path).claim("test")
        publisher = Publisher(db_path, settings)
        publisher.publish(
            first,
            candidate(db_path),
            prepare_content(settings.staging_root / "first", fixture),
            verified_at=time.time(),
        )
        root = publisher.release_root(RELEASE)
        previous = os.readlink(root / "current")
        fixture["sign"](b"second verified ISO")
        discovery.check(RELEASE)
        second = Queue(db_path).claim("test")
        original_finish = publisher._finish

        def interrupted(*args, **kwargs):
            raise RuntimeError("simulated power loss after atomic pointer switch")

        monkeypatch.setattr(publisher, "_finish", interrupted)
        with pytest.raises(RuntimeError):
            publisher.publish(
                second,
                candidate(db_path),
                prepare_content(settings.staging_root / "second", fixture),
                verified_at=time.time(),
            )
        assert os.readlink(root / "current") != previous
        assert (root / previous / FILENAME).read_bytes() == fixture["payload"]
        monkeypatch.setattr(publisher, "_finish", original_finish)
        assert publisher.reconcile_prepared()[0]["action"] == "committed_verified_pointer"
        assert Queue(db_path).list_jobs()[-1]["state"] == "succeeded"
        assert publisher.reconcile_prepared() == []


@pytest.mark.skipif(os.name != "posix", reason="Atomic directory publication requires Linux")
def test_corrupt_interrupted_candidate_restores_previous_verified_pointer(
    db_path, tmp_path, monkeypatch
):
    with signed_source(tmp_path) as fixture:
        settings = fixture["settings"]
        IsoWorker(db_path, settings)._paths()
        discovery = Discovery(db_path, settings)
        publisher = Publisher(db_path, settings)
        discovery.check(RELEASE)
        first = Queue(db_path).claim("test")
        publisher.publish(
            first,
            candidate(db_path),
            prepare_content(settings.staging_root / "one", fixture),
            verified_at=time.time(),
        )
        root = publisher.release_root(RELEASE)
        previous = os.readlink(root / "current")
        fixture["sign"](b"updated ISO")
        discovery.check(RELEASE)
        second = Queue(db_path).claim("test")
        original_finish = publisher._finish
        monkeypatch.setattr(
            publisher, "_finish", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("power loss"))
        )
        with pytest.raises(RuntimeError):
            publisher.publish(
                second,
                candidate(db_path),
                prepare_content(settings.staging_root / "two", fixture),
                verified_at=time.time(),
            )
        (root / "current" / "SHA256SUMS").write_bytes(b"damaged")
        monkeypatch.setattr(publisher, "_finish", original_finish)
        assert publisher.reconcile_prepared()[0]["action"] == "restored_previous"
        assert os.readlink(root / "current") == previous
        assert publisher.reconcile_prepared() == []


@pytest.mark.skipif(os.name != "posix", reason="Linux fenced publication")
def test_expired_owner_cannot_switch_publication_pointer(db_path, tmp_path):
    with signed_source(tmp_path) as fixture:
        settings = fixture["settings"]
        IsoWorker(db_path, settings)._paths()
        Discovery(db_path, settings).check(RELEASE, now=1)
        job = Queue(db_path).claim("expired", now=2, lease_seconds=1)
        publisher = Publisher(db_path, settings)
        with pytest.raises(LeaseLost):
            publisher.publish(
                job,
                candidate(db_path),
                prepare_content(settings.staging_root / "content", fixture),
                verified_at=2,
            )
        assert not (publisher.release_root(RELEASE) / "current").exists()


@pytest.mark.skipif(os.name != "posix", reason="Linux generation retention")
def test_return_to_previous_fingerprint_republishes_and_prunes_only_unprotected_generation(
    db_path, tmp_path
):
    with signed_source(tmp_path) as fixture:
        settings = replace(fixture["settings"], rollback_retention_seconds=0)
        IsoWorker(db_path, settings)._paths()
        discovery = Discovery(db_path, settings)
        publisher = Publisher(db_path, settings)
        pointers = []
        for index, data in enumerate(
            (fixture["payload"], b"second generation", fixture["payload"])
        ):
            fixture["sign"](data)
            discovery.check(RELEASE)
            job = Queue(db_path).claim("test")
            assert job is not None
            item = candidate(db_path)
            publisher.publish(
                job,
                item,
                prepare_content(settings.staging_root / str(index), fixture, item),
                verified_at=time.time(),
            )
            pointers.append(os.readlink(publisher.release_root(RELEASE) / "current"))
        root = publisher.release_root(RELEASE)
        assert pointers[0] != pointers[2]
        assert publisher.prune() == 1
        assert not (root / pointers[0]).exists()
        assert (root / pointers[1] / FILENAME).read_bytes() == b"second generation"
        assert (root / pointers[2] / FILENAME).read_bytes() == fixture["payload"]
        assert publisher.reconcile_current()[0]["action"] == "verified_current"


@pytest.mark.skipif(os.name != "posix", reason="Linux missing publication recovery")
def test_missing_current_withdraws_public_urls_and_allows_verified_redownload(db_path, tmp_path):
    with signed_source(tmp_path) as fixture:
        settings = fixture["settings"]
        IsoWorker(db_path, settings)._paths()
        discovery = Discovery(db_path, settings)
        publisher = Publisher(db_path, settings)
        discovery.check(RELEASE)
        job = Queue(db_path).claim("test")
        publisher.publish(
            job,
            candidate(db_path),
            prepare_content(settings.staging_root / "missing", fixture),
            verified_at=time.time(),
        )
        (publisher.release_root(RELEASE) / "current").unlink()
        assert publisher.reconcile_current()[0]["action"] == "withdrew_invalid_pointer"
        with connect(db_path, readonly=True) as connection:
            row = connection.execute(
                "SELECT published_at,verified_at,download_url FROM releases WHERE id=?", (RELEASE,)
            ).fetchone()
            assert tuple(row) == (None, None, None)
        assert discovery.check(RELEASE)["disposition"] == "requeued"
        assert Queue(db_path).claim("recovery") is not None


@pytest.mark.skipif(
    os.name != "posix" or not os.environ.get("SUDO_TEST_TUNASYNC"),
    reason="Requires the pinned real Linux tunasync binary",
)
def test_real_tunasync_runs_one_transfer_then_verified_atomic_publication(db_path, tmp_path):
    with signed_source(tmp_path) as fixture:
        settings = replace(
            fixture["settings"],
            tunasync_binary=os.environ["SUDO_TEST_TUNASYNC"],
            curl_binary=shutil.which("curl"),
        )
        Discovery(db_path, settings).check(RELEASE)
        result = IsoWorker(db_path, settings).once()
        assert result["status"] == "published", result
        assert result["executor"]["attempts"] == 1
        assert fixture["requests"].count(("GET", "/" + FILENAME)) == 1
        root = Publisher(db_path, settings).release_root(RELEASE)
        assert (root / "current" / FILENAME).read_bytes() == fixture["payload"]
        assert IsoWorker(db_path, settings).once()["status"] == "idle"
        with connect(db_path, readonly=True) as connection:
            row = connection.execute(
                "SELECT state,provenance,download_url FROM releases WHERE id=?", (RELEASE,)
            ).fetchone()
            assert row["state"] == "UP_TO_DATE"
            assert row["provenance"] == "fixture"
            assert "/iso/fixtures/" in row["download_url"]


@pytest.mark.skipif(
    os.name != "posix" or not os.environ.get("SUDO_TEST_TUNASYNC"),
    reason="Requires the pinned real Linux tunasync binary",
)
def test_real_tunasync_http_failure_retries_without_replacing_verified_publication(
    db_path, tmp_path
):
    with signed_source(tmp_path) as fixture:
        settings = replace(
            fixture["settings"],
            tunasync_binary=os.environ["SUDO_TEST_TUNASYNC"],
            curl_binary=shutil.which("curl"),
        )
        discovery = Discovery(db_path, settings)
        worker = IsoWorker(db_path, settings)
        discovery.check(RELEASE)
        assert worker.once()["status"] == "published"
        root = worker.publisher.release_root(RELEASE)
        previous = os.readlink(root / "current")
        original = (root / previous / FILENAME).read_bytes()

        updated = b"verified ISO after upstream recovery\n" * 2048
        fixture["sign"](updated)
        update = discovery.check(RELEASE)
        fixture["iso_http"]["unavailable"] = True
        failed = worker.once()
        assert failed["status"] == "failed" and failed["reason"] == "transfer_failed"
        assert fixture["iso_http"]["responses"] == [200, 503]
        assert os.readlink(root / "current") == previous
        assert (root / previous / FILENAME).read_bytes() == original
        with connect(db_path, readonly=True) as connection:
            attempt = connection.execute(
                "SELECT * FROM job_attempts WHERE job_id=? ORDER BY id DESC LIMIT 1",
                (update["job_id"],),
            ).fetchone()
            job = connection.execute(
                "SELECT * FROM jobs WHERE id=?", (update["job_id"],)
            ).fetchone()
            assert job["state"] == "retry_wait" and job["attempts"] == 1
            assert job["available_at"] - attempt["finished_at"] == 300
            assert attempt["outcome"] == "failed" and attempt["error_code"] == "transfer_failed"
        failed_logs = settings.staging_root / f"{job['id']}-{attempt['lease_token']}" / "logs"
        latest = failed_logs / "latest"
        assert latest.is_symlink()
        assert os.readlink(latest).endswith(".log.fail")
        assert latest.is_file() and not (failed_logs / os.readlink(latest)).is_symlink()

        # Retry cleanup must accept tunasync's real failure log link without
        # bypassing the scheduled backoff or disturbing the verified generation.
        assert worker.once()["status"] == "idle"
        assert fixture["iso_http"]["responses"] == [200, 503]
        assert os.readlink(root / "current") == previous
        assert (root / previous / FILENAME).read_bytes() == original
        with transaction(db_path) as connection:
            connection.execute(
                "UPDATE jobs SET available_at=0 WHERE id=? AND state='retry_wait'",
                (job["id"],),
            )
        fixture["iso_http"]["unavailable"] = False
        recovered = worker.once()
        assert recovered["status"] == "published", recovered
        assert recovered["job_id"] == job["id"]
        assert recovered["executor"]["engine"] == "tunasync-v0.10.0/curl"
        assert recovered["executor"]["attempts"] == 1
        assert fixture["iso_http"]["responses"] == [200, 503, 200]
        assert os.readlink(root / "current") != previous
        assert (root / "current" / FILENAME).read_bytes() == updated
        assert (root / previous / FILENAME).read_bytes() == original
        assert latest.is_file()
        item = candidate(db_path)
        verify_content(
            item, (root / "current").resolve(), settings, "Ubuntu", lambda: None, metadata=True
        )
        with connect(db_path, readonly=True) as connection:
            attempts = connection.execute(
                "SELECT lease_token,outcome,verified_at FROM job_attempts WHERE job_id=? ORDER BY id",
                (job["id"],),
            ).fetchall()
            assert len(attempts) == 2
            assert attempts[0]["outcome"] == "failed"
            assert attempts[1]["outcome"] == "published" and attempts[1]["verified_at"] is not None
            assert attempts[0]["lease_token"] != attempts[1]["lease_token"]
            assert (
                connection.execute(
                    "SELECT COUNT(*) FROM iso_publications WHERE state='committed'"
                ).fetchone()[0]
                == 2
            )


@pytest.mark.skipif(
    os.name != "posix" or not os.environ.get("SUDO_TEST_TUNASYNC"),
    reason="Requires the pinned real Linux tunasync binary",
)
def test_real_tunasync_checksum_failure_and_capacity_refusal_do_not_publish(db_path, tmp_path):
    with signed_source(tmp_path) as fixture:
        settings = replace(
            fixture["settings"],
            tunasync_binary=os.environ["SUDO_TEST_TUNASYNC"],
            curl_binary=shutil.which("curl"),
        )
        Discovery(db_path, settings).check(RELEASE)
        changed = b"X" + fixture["payload"][1:]
        (fixture["source"] / FILENAME).write_bytes(changed)
        result = IsoWorker(db_path, settings).once()
        assert result["status"] == "failed" and result["reason"] == "integrity_failed", result
        assert fixture["requests"].count(("GET", "/" + FILENAME)) == 1
        assert not (Publisher(db_path, settings).release_root(RELEASE) / "current").exists()
        with transaction(db_path) as connection:
            connection.execute("UPDATE jobs SET available_at=0 WHERE state='retry_wait'")
        result = IsoWorker(db_path, replace(settings, min_free_bytes=2**63)).once()
        assert result["reason"] == "insufficient_storage"
        assert fixture["requests"].count(("GET", "/" + FILENAME)) == 1


@pytest.mark.skipif(
    os.name != "posix" or not os.environ.get("SUDO_TEST_TUNASYNC"),
    reason="Requires the real Linux transfer process tree",
)
def test_parent_sigkill_releases_transfer_locks_and_competing_worker_stays_out(db_path, tmp_path):
    with signed_source(tmp_path, transfer_delay=0.1) as fixture:
        settings = replace(
            fixture["settings"],
            tunasync_binary=os.environ["SUDO_TEST_TUNASYNC"],
            curl_binary=shutil.which("curl"),
        )
        Discovery(db_path, settings).check(RELEASE)
        config = tmp_path / "worker-settings.json"
        config.write_text(json.dumps(asdict(settings), default=str))
        script = (
            "import json,sys; from pathlib import Path; from sudo_mirror.iso.config import IsoSettings; "
            "from sudo_mirror.iso.worker import IsoWorker; c=json.loads(Path(sys.argv[2]).read_text()); "
            "c.update({k:Path(c[k]) for k in ('staging_root','published_root','lock_root')}); "
            "c['keyrings']={k:Path(v) for k,v in c['keyrings'].items()}; "
            "print(IsoWorker(Path(sys.argv[1]),IsoSettings(**c)).once())"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", script, str(db_path), str(config)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 20
            while ("GET", "/" + FILENAME) not in fixture["requests"]:
                assert process.poll() is None, process.communicate()
                assert time.monotonic() < deadline, "real tunasync did not begin its transfer"
                time.sleep(0.05)
            assert IsoWorker(db_path, settings).once()["status"] == "busy"
            with connect(db_path, readonly=True) as connection:
                interrupted = dict(
                    connection.execute("SELECT * FROM jobs WHERE state='running'").fetchone()
                )
            process.kill()
            process.wait(timeout=5)
            deadline = time.monotonic() + 10
            while True:
                try:
                    with exclusive_lock(settings.lock_root / "global.lock"):
                        break
                except LockBusy:
                    assert time.monotonic() < deadline, (
                        "orphan supervisor retained the global transfer lock"
                    )
                    time.sleep(0.05)
            partial = next(settings.staging_root.glob("*/content/*.iso"))
            size = partial.stat().st_size
            time.sleep(0.3)
            assert partial.stat().st_size == size
            assert size < len(fixture["payload"])
            assert not (Publisher(db_path, settings).release_root(RELEASE) / "current").exists()
            assert Queue(db_path).recover_expired(now=time.time() + settings.lease_seconds + 1) == 1
            with transaction(db_path) as connection:
                failed = connection.execute(
                    "SELECT outcome,error_code FROM job_attempts WHERE lease_token=?",
                    (interrupted["lease_token"],),
                ).fetchone()
                assert tuple(failed) == ("failed", "lease_expired")
                # Advance only this fixture's retry eligibility; the interrupted
                # process, expired lease, cleanup and next transfer stay real.
                connection.execute(
                    "UPDATE jobs SET available_at=0 WHERE id=? AND state='retry_wait'",
                    (interrupted["id"],),
                )
            result = IsoWorker(db_path, settings).once()
            assert result["status"] == "published", result
            assert result["job_id"] == interrupted["id"]
            assert result["executor"]["attempts"] == 1
            assert not partial.exists()
            current = Publisher(db_path, settings).release_root(RELEASE) / "current"
            item = candidate(db_path)
            verify_content(
                item, current.resolve(), settings, item["distribution"], lambda: None, metadata=True
            )
            assert (
                sha256((current / FILENAME).read_bytes()).hexdigest()
                == sha256(fixture["payload"]).hexdigest()
            )
            assert fixture["requests"].count(("GET", "/" + FILENAME)) == 2
            with connect(db_path, readonly=True) as connection:
                attempts = connection.execute(
                    "SELECT lease_token,outcome,verified_at FROM job_attempts WHERE job_id=? ORDER BY id",
                    (interrupted["id"],),
                ).fetchall()
                assert len(attempts) == 2
                assert attempts[1]["lease_token"] != interrupted["lease_token"]
                assert attempts[1]["outcome"] == "published"
                assert attempts[1]["verified_at"] is not None
                release = connection.execute(
                    "SELECT state,provenance,download_url FROM releases WHERE id=?", (RELEASE,)
                ).fetchone()
                assert release["state"] == "UP_TO_DATE" and release["provenance"] == "fixture"
                assert "/iso/fixtures/" in release["download_url"]
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
