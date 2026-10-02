"""Recovery-harness refusal boundaries; real service acceptance requires QEMU."""

from hashlib import sha256
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from types import SimpleNamespace
import urllib.error

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import ci_recovery_apt as apt
import ci_recovery_platform as platform


@pytest.fixture
def refill_queue(tmp_path, monkeypatch):
    from sudo_mirror.database import initialize
    from sudo_mirror.queue import Queue

    database = tmp_path / "state.sqlite3"
    initialize(database)
    queue = Queue(database)
    stamp = time.time() - 600
    completed = queue.enqueue(platform.ISO, "a" * 64, provenance="fixture", now=stamp).job_id
    lease = queue.claim("fixture", now=stamp + 1)
    queue.complete(completed, lease["lease_token"], now=stamp + 2)
    running = queue.enqueue(
        "debian-12-dvd-1-amd64", "b" * 64, provenance="fixture", now=stamp + 3
    ).job_id
    queue.claim("fixture", lease_seconds=1, now=stamp + 4)
    queued = queue.enqueue(
        "debian-13-dvd-1-amd64", "c" * 64, provenance="fixture", now=stamp + 5
    ).job_id
    queue.recover_expired(now=stamp + 6)
    # The recovered running lease waits 300 seconds; all three jobs are due,
    # with the genuine upstream candidate behind both retained fixture jobs.
    target = queue.enqueue(platform.ISO, "d" * 64, provenance="upstream", now=stamp + 370).job_id
    config = tmp_path / "iso.toml"
    config.write_text(f'fixture = false\nenabled_transfers = ["{platform.ISO}"]\n')
    monkeypatch.setattr(platform, "DATABASE", database)
    monkeypatch.setattr(platform, "ISO_CONFIG", config)
    monkeypatch.setattr(
        platform,
        "run",
        lambda *args, **kwargs: b"Result=exit-code\nExecMainCode=1\nExecMainStatus=1\n",
    )
    return (
        database,
        queue,
        {"jobs": {"completed": completed, "running": running, "queued": queued}},
        target,
    )


@pytest.mark.skipif(os.name != "posix", reason="Real ISO worker filesystem locking requires Linux")
def test_refill_continues_actual_disabled_fixture_attempts_but_rejects_upstream_failure(
    refill_queue, tmp_path, monkeypatch
):
    from sudo_mirror.iso.config import IsoSettings
    from sudo_mirror.iso.worker import IsoWorker

    database, _, expected, target = refill_queue
    settings = IsoSettings(
        staging_root=tmp_path / "staging",
        published_root=tmp_path / "published",
        lock_root=tmp_path / "locks",
        keyrings={"Ubuntu": tmp_path / "ubuntu.gpg", "Debian": tmp_path / "debian.gpg"},
        public_base_url="https://dev.sudo.kevin.moe",
        enabled_transfers=(platform.ISO,),
    )
    worker = IsoWorker(database, settings)
    results = []

    def execute(arguments, **kwargs):
        assert arguments == ["systemctl", "start", "sudo-iso-worker.service"]
        result = worker.once()
        results.append(result)
        return subprocess.CompletedProcess(
            arguments, 1 if result["status"] == "failed" else 0, b"", b""
        )

    monkeypatch.setattr(platform.subprocess, "run", execute)
    previous = platform.queue_evidence()
    for wanted in ("queued", "running"):
        evidence = platform.refill_worker_once(expected)
        assert evidence["job_id"] == expected["jobs"][wanted]
        assert evidence["result"] == "expected_disabled_fixture_rejected"
        assert evidence["previous_history_unchanged"]
    with pytest.raises(platform.recovery.RecoveryError, match="official_iso_worker_failed"):
        platform.refill_worker_once(expected)
    assert results[-1] == {
        "status": "failed",
        "job_id": target,
        "release_id": platform.ISO,
        "reason": "integrity_failed",
    }
    after = platform.queue_evidence()
    assert all(
        after["job_attempts"][key] == value for key, value in previous["job_attempts"].items()
    )
    assert set(after["jobs"]) == set(previous["jobs"])
    assert len(after["job_attempts"]) == len(previous["job_attempts"]) + 3


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "no_attempt",
        "unit_failed",
        "nonzero_other",
        "wrong_reason",
        "unexpected_id",
        "changed_old_attempt",
        "changed_other_job",
        "extra_attempt",
        "enabled_fixture",
        "fixture_mode",
    ],
)
def test_refill_accepts_only_complete_expected_failure_evidence(refill_queue, monkeypatch, fault):
    database, queue, expected, _ = refill_queue
    if fault == "enabled_fixture":
        platform.ISO_CONFIG.write_text(
            'fixture = false\nenabled_transfers = ["debian-13-dvd-1-amd64"]\n'
        )
    if fault == "fixture_mode":
        platform.ISO_CONFIG.write_text(f'fixture = true\nenabled_transfers = ["{platform.ISO}"]\n')
    if fault == "unexpected_id":
        expected["jobs"]["queued"] = 99999
    if fault == "unit_failed":
        monkeypatch.setattr(
            platform,
            "run",
            lambda *args, **kwargs: b"Result=timeout\nExecMainCode=2\nExecMainStatus=9\n",
        )
    calls = []

    def execute(arguments, **kwargs):
        calls.append(arguments)
        if fault != "no_attempt":
            job = queue.claim("iso-worker")
            queue.fail(
                job["id"],
                job["lease_token"],
                "integrity_failed" if fault == "wrong_reason" else "transfer_failed",
            )
            with sqlite3.connect(database) as connection:
                if fault == "changed_old_attempt":
                    connection.execute("UPDATE job_attempts SET error_code='changed' WHERE id=1")
                if fault == "changed_other_job":
                    connection.execute(
                        "UPDATE jobs SET last_error='changed' WHERE id=?",
                        (expected["jobs"]["completed"],),
                    )
            if fault == "extra_attempt":
                other = queue.claim("iso-worker")
                queue.fail(other["id"], other["lease_token"], "transfer_failed")
        return subprocess.CompletedProcess(
            arguments, 3 if fault == "nonzero_other" else 1, b"private", b"private"
        )

    monkeypatch.setattr(platform.subprocess, "run", execute)
    if fault == "none":
        result = platform.refill_worker_once(expected)
        assert result["job_id"] == expected["jobs"]["queued"]
        assert "private" not in json.dumps(result)
        assert result["state"] == "retry_wait"
    else:
        with pytest.raises(
            platform.recovery.RecoveryError,
            match="official_iso_worker_failed|unexpected_refill_worker_policy",
        ):
            platform.refill_worker_once(expected)
    if fault in ("enabled_fixture", "fixture_mode"):
        assert calls == []


@pytest.mark.parametrize("logical,allocated", [(4096, 3584), (3584, 4096)])
def test_storage_refuses_sparse_or_wrong_size_image_with_path_free_diagnostic(
    logical, allocated, monkeypatch
):
    image = SimpleNamespace(
        stat=lambda: SimpleNamespace(st_size=logical, st_blocks=allocated // 512),
        is_symlink=lambda: False,
    )
    monkeypatch.setattr(platform, "IMAGES", {"iso": (image, Path("/private-fixture"), 4096)})
    monkeypatch.setattr(
        platform.shutil, "disk_usage", lambda _: SimpleNamespace(free=3 * platform.GIB)
    )
    with pytest.raises(platform.StorageFailure, match="platform_image_not_reserved") as caught:
        platform.storage()
    assert caught.value.storage == {
        "image": "iso",
        "expected_bytes": 4096,
        "logical_bytes": logical,
        "allocated_bytes": allocated,
    }
    assert "private" not in json.dumps(caught.value.storage)


@pytest.mark.parametrize(
    "filename",
    (
        "../../secret",
        "/pool/main/b/base-files/x.deb",
        "pool/main/b/base-files/base-files_13.1_arm64.deb",
    ),
)
def test_signed_package_metadata_cannot_select_unbounded_or_external_file(filename):
    with pytest.raises(apt.recovery.RecoveryError, match="metadata_invalid"):
        apt.package_metadata(f"Filename: {filename}\nSHA256: {'a' * 64}\nSize: 100\n")


def test_cache_log_deltas_distinguish_real_upstream_io_and_reuse():
    before = ["100|I|50"]
    cold = before + ["101|I|100", "101|O|100"]
    warm = cold + ["102|O|100"]
    assert apt.log_delta(before, cold) == {
        "incoming_records": 1,
        "outgoing_records": 1,
        "incoming_bytes": 100,
        "outgoing_bytes": 100,
    }
    assert apt.log_delta(cold, warm) == {
        "incoming_records": 0,
        "outgoing_records": 1,
        "incoming_bytes": 0,
        "outgoing_bytes": 100,
    }
    with pytest.raises(apt.recovery.RecoveryError, match="window_changed"):
        apt.log_delta(before, warm[1:])
    with pytest.raises(apt.recovery.RecoveryError, match="format_invalid"):
        apt.log_delta([], ["102|O|-5"])


def test_configured_destination_with_existing_grafana_database_is_rejected(monkeypatch):
    monkeypatch.setattr(
        platform,
        "run",
        lambda args, **kw: b"inactive\n" if "--property=ActiveState" in args else b"disabled\n",
    )
    monkeypatch.setattr(
        platform.Path,
        "exists",
        lambda path: path.as_posix() == "/var/lib/sudometrics/grafana/grafana.db",
    )
    with pytest.raises(platform.recovery.RecoveryError, match="initialized_before_restore"):
        platform.verify_unstarted()


def test_changed_old_secret_refuses_activation_before_any_service_command(tmp_path, monkeypatch):
    monkeypatch.setattr(platform, "BASE", tmp_path)
    secret = tmp_path / "secret"
    secret.write_bytes(b"changed")
    (tmp_path / "expected.json").write_text(
        json.dumps({"configuration": {"grafana-admin-password": sha256(b"old").hexdigest()}})
    )
    monkeypatch.setattr(
        platform.recovery, "ENTRIES", {"grafana-admin-password": SimpleNamespace(path=str(secret))}
    )
    commands = []
    monkeypatch.setattr(platform, "run", lambda args, **kwargs: commands.append(args))
    with pytest.raises(platform.recovery.RecoveryError, match="credential_differs"):
        platform.restore_monitoring("a" * 40)
    assert commands == []


def test_https_client_refuses_real_development_dns_before_reading_credentials(monkeypatch):
    monkeypatch.setattr(
        platform.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("45.77.174.139", 443))],
    )
    opened = []
    monkeypatch.setattr(platform.urllib.request, "build_opener", lambda *args: opened.append(args))
    with pytest.raises(
        platform.recovery.RecoveryError, match="private_guest_https_identity_invalid"
    ):
        platform.request("https://dev.sudo.kevin.moe/api/v1/status", authenticated=True)
    assert opened == []


def test_full_https_iso_must_match_the_signed_candidate_digest(tmp_path, monkeypatch):
    item = {
        "download_url": "https://dev.sudo.kevin.moe/iso/test.iso",
        "bytes": 4,
        "sha256": sha256(b"good").hexdigest(),
    }
    monkeypatch.setattr(platform, "BASE", tmp_path)
    monkeypatch.setattr(platform, "endpoint_identity", lambda: None)
    monkeypatch.setattr(platform, "publication", lambda: item)

    def response(url, authenticated=False, **kwargs):
        if not authenticated:
            raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)
        body = io.BytesIO(b"evil")
        body.status = 200
        return body

    monkeypatch.setattr(platform, "request", response)
    with pytest.raises(platform.recovery.RecoveryError, match="full_checksum_mismatch"):
        platform.verify_iso_http(full=True)
    assert not (tmp_path / "official-iso.json").exists()
