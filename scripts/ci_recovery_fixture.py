"""Explicit fixture evidence for the isolated Debian recovery guests."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import time
import urllib.request

import recovery_bundle as recovery
from sudo_mirror.alerts import AlertStore
from sudo_mirror.queue import Queue
from sudo_mirror.rollups import save_with_rollups


RELEASES = ("ubuntu-22.04-server-amd64", "debian-12-dvd-1-amd64", "debian-13-dvd-1-amd64")


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise recovery.RecoveryError(reason)


def history(connection) -> list:
    return [
        list(row)
        for row in connection.execute(
            "SELECT id,fingerprint,severity,code,first_seen,last_seen,acknowledged_at,acknowledged_by,occurrences,provenance FROM alerts ORDER BY id"
        )
    ]


def events(connection) -> list:
    return [
        list(row)
        for row in connection.execute(
            "SELECT id,alert_id,event,occurred_at,actor FROM alert_events ORDER BY id"
        )
    ]


def metric_history(connection) -> list:
    return [
        list(row)
        for row in connection.execute(
            "SELECT day,source,observed,coverage_start,coverage_end,counters,reasons,peak_complete,peak_bytes "
            "FROM metric_daily ORDER BY day,source"
        )
    ]


def network_history(connection) -> list:
    return [
        list(row)
        for row in connection.execute(
            "SELECT day,samples,covered_seconds,coverage_start,coverage_end,"
            "peak_egress,peak_ingress,reasons FROM network_daily ORDER BY day"
        )
    ]


def seed_network(path: Path, stamp: float) -> list:
    """Explicit counter-history fixtures, never claimed as real network traffic."""
    day = datetime.fromtimestamp(stamp, timezone.utc).date().isoformat()
    with sqlite3.connect(path) as connection:
        connection.execute(
            "INSERT INTO network_daily(day,samples,covered_seconds,coverage_start,coverage_end,"
            "peak_egress,peak_ingress,reasons) VALUES(?,2,120,?,?,1250000.5,2500000.25,?)",
            (day, stamp - 120, stamp, '["fixture_partial"]'),
        )
        connection.execute(
            "INSERT INTO network_baseline(id,last_attempt,state,reason,sampled_at,monotonic_at,"
            "boot_time,boot_id,interfaces,counters,last_sample_at) "
            "VALUES(1,?,'observed',NULL,?,1234,1,'00000000-0000-4000-8000-000000000001',?,?,?)",
            (
                stamp,
                stamp,
                '["fixture0"]',
                '{"fixture0":{"rx":300000000,"tx":150000000}}',
                stamp,
            ),
        )
        return network_history(connection)


def seed_metrics(path: Path, stamp: float) -> dict:
    """Use the real cursor collector on explicit anonymous fixture records."""
    current = datetime.fromtimestamp(stamp, timezone.utc)
    midnight = current.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    old_second, open_second = int(midnight - 12 * 3600), int(stamp) - 1

    def line(second, amount):
        date = datetime.fromtimestamp(second, timezone.utc).isoformat()
        return f"{date} GET 200 {amount} 0.1\n"

    with tempfile.TemporaryDirectory(
        prefix="recovery-metric-fixture-", dir=path.parent
    ) as directory:
        sources = {
            name: Path(directory) / filename
            for name, filename in (
                ("nginx-apt", "apt.log"),
                ("nginx-iso", "iso.log"),
                ("acng", "cache.log"),
            )
        }
        sources["nginx-apt"].write_text(line(old_second, 120) + line(open_second, 80))
        sources["nginx-iso"].write_text(line(old_second, 640) + line(open_second, 320))
        sources["acng"].write_text(f"{old_second}|I|50\n{old_second}|O|120\n{open_second}|O|80\n")
        save_with_rollups(path, {"generated_at": stamp, "provenance": "fixture"}, sources)
    with sqlite3.connect(path) as connection:
        require(
            connection.execute("SELECT count(*) FROM metric_cursors").fetchone()[0] == 3,
            "fixture_metric_cursors_missing",
        )
        require(
            connection.execute("SELECT count(*) FROM metric_peak_buckets").fetchone()[0] > 0,
            "fixture_open_peak_missing",
        )
        pending_days = {
            row[0]
            for row in connection.execute(
                "SELECT date(second,'unixepoch') FROM metric_peak_buckets"
            )
        }
        daily = metric_history(connection)
        # These open-second peaks must lose completeness on a different host.
        for row in daily:
            if row[0] in pending_days:
                row[7] = 0
        public = [
            json.loads(row[5])
            for row in daily
            if row[0].startswith(str(current.year) + "-") and row[1].startswith("nginx-")
        ]
        return {
            "daily_after_restore": daily,
            "requests": sum(item["requests"] for item in public),
            "download_bytes": sum(item["download_bytes"] for item in public),
            "period": "year",
            "year": current.year,
            "month": current.month,
            "provenance": "fixture",
        }


def seed_database(path: Path) -> dict:
    with sqlite3.connect(path) as connection:
        require(
            connection.execute("SELECT count(*) FROM jobs").fetchone()[0] == 0
            and connection.execute("SELECT count(*) FROM alerts").fetchone()[0] == 0,
            "fixture_requires_empty_history",
        )
    stamp = time.time()
    queue = Queue(path)
    completed = queue.enqueue(RELEASES[0], "a" * 64, provenance="fixture", now=stamp)
    lease = queue.claim("recovery-fixture-a", now=stamp + 1)
    queue.complete(completed.job_id, lease["lease_token"], now=stamp + 2)
    running = queue.enqueue(RELEASES[1], "b" * 64, provenance="fixture", now=stamp + 3)
    running_lease = queue.claim("recovery-fixture-a", lease_seconds=3600, now=stamp + 4)
    queued = queue.enqueue(RELEASES[2], "c" * 64, provenance="fixture", now=stamp + 5)
    alerts = AlertStore(path)
    alert = alerts.observe(
        code="disk_low",
        subject="mirror-storage",
        outcome="unhealthy",
        severity="warning",
        provenance="fixture",
        observed_at=stamp,
        data={"total_bytes": 10000, "free_bytes": 100},
    )
    alerts.acknowledge(alert, actor="fixture-operator", now=stamp + 1)
    with sqlite3.connect(path) as connection:
        connection.execute("UPDATE packages SET health='available',last_check=?", (stamp,))
        connection.execute(
            "UPDATE releases SET state='UP_TO_DATE',provenance='fixture',last_check=?,last_successful_check=?,"
            "published_at=?,verified_at=?,published_fingerprint=?,bytes=1024,"
            "download_url='https://dev.sudo.kevin.moe/iso/recovery-fixture.iso',"
            "checksum_url='https://dev.sudo.kevin.moe/iso/SHA256SUMS',"
            "signature_url='https://dev.sudo.kevin.moe/iso/SHA256SUMS.gpg' WHERE id=?",
            (stamp, stamp, stamp, stamp, "a" * 64, RELEASES[0]),
        )
        connection.execute(
            "INSERT INTO iso_publications(release_id,fingerprint,job_id,lease_token,directory_name,state,verified_at,published_at)"
            " VALUES(?,?,?,?,?,'committed',?,?)",
            (
                RELEASES[0],
                "a" * 64,
                completed.job_id,
                lease["lease_token"],
                "a" * 64 + "-123456789abc",
                stamp,
                stamp,
            ),
        )
        connection.execute(
            "INSERT OR REPLACE INTO runtime_snapshots VALUES('metrics',?,'{}')", (stamp,)
        )
        expected = {
            "format": 1,
            "provenance": "fixture",
            "jobs": {
                "completed": completed.job_id,
                "running": running.job_id,
                "queued": queued.job_id,
            },
            "invalidated_lease": running_lease["lease_token"],
            "alerts": history(connection),
            "events": events(connection),
        }
    expected["metrics"] = seed_metrics(path, stamp)
    expected["network_daily"] = seed_network(path, stamp)
    expected["counts"] = recovery.validate_database(path)
    return expected


def assert_restored_state(path: Path, expected: dict, *, recovered=False) -> dict:
    counts = recovery.validate_database(path)
    require(counts == expected["counts"], "restored_counts_differ")
    with sqlite3.connect(path) as connection:
        require(history(connection) == expected["alerts"], "alert_history_not_preserved")
        require(events(connection) == expected["events"], "alert_events_not_preserved")
        require(
            connection.execute("SELECT count(*) FROM runtime_snapshots").fetchone()[0] == 0,
            "stale_runtime_snapshot_retained",
        )
        require(
            connection.execute(
                "SELECT count(*) FROM monitor_observations WHERE outcome!='unknown' OR provenance!='unobserved'"
            ).fetchone()[0]
            == 0,
            "stale_monitor_observation_retained",
        )
        require(
            connection.execute(
                "SELECT count(*) FROM packages WHERE health!='unknown' OR last_check IS NOT NULL"
            ).fetchone()[0]
            == 0,
            "old_package_health_retained",
        )
        require(
            connection.execute(
                "SELECT count(*) FROM releases WHERE download_url IS NOT NULL OR checksum_url IS NOT NULL "
                "OR signature_url IS NOT NULL OR published_fingerprint IS NOT NULL OR published_at IS NOT NULL "
                "OR verified_at IS NOT NULL OR bytes IS NOT NULL"
            ).fetchone()[0]
            == 0,
            "missing_content_still_published",
        )
        require(
            connection.execute(
                "SELECT count(*) FROM iso_publications WHERE state!='abandoned'"
            ).fetchone()[0]
            == 0,
            "missing_generation_still_committed",
        )
        require(
            metric_history(connection) == expected["metrics"]["daily_after_restore"],
            "daily_metric_history_not_preserved",
        )
        require(
            network_history(connection) == expected["network_daily"],
            "daily_network_throughput_not_preserved",
        )
        require(
            connection.execute("SELECT count(*) FROM network_baseline").fetchone()[0] == 0,
            "old_network_baseline_retained",
        )
        require(
            connection.execute("SELECT count(*) FROM metric_cursors").fetchone()[0] == 0,
            "old_metric_cursor_retained",
        )
        require(
            connection.execute("SELECT count(*) FROM metric_peak_buckets").fetchone()[0] == 0,
            "old_open_peak_retained",
        )
        require(
            connection.execute(
                "SELECT id,last_collected,sealed_before,recovery_pending FROM metric_rollup_state"
            ).fetchall()
            == [(1, None, None, 1)],
            "restored_metric_collector_not_reset",
        )
    jobs = {item["id"]: item for item in Queue(path).list_jobs()}
    require(
        jobs[expected["jobs"]["completed"]]["state"] == "superseded",
        "completed_content_not_invalidated",
    )
    require(jobs[expected["jobs"]["queued"]]["state"] == "queued", "queued_job_not_preserved")
    running = jobs[expected["jobs"]["running"]]
    if recovered:
        require(
            running["state"] == "retry_wait"
            and running["lease_token"] is None
            and running["last_error"] == "lease_expired",
            "expired_lease_not_recovered",
        )
    else:
        require(
            running["state"] == "running" and running["lease_expires_at"] == 0,
            "old_lease_not_invalidated",
        )
    try:
        Queue(path).heartbeat(running["id"], expected["invalidated_lease"], now=time.time())
    except Exception as error:
        require(type(error).__name__ == "LeaseLost", "unexpected_lease_rejection")
    else:
        raise recovery.RecoveryError("old_worker_can_heartbeat")
    return {
        "counts": counts,
        "assertions": [
            "schema_integrity",
            "queue_preserved",
            "old_lease_rejected",
            "alert_history_preserved",
            "missing_download_urls_removed",
            "old_observations_removed",
            "daily_metric_history_preserved",
            "daily_network_throughput_preserved",
            "old_network_baseline_removed",
            "old_metric_cursors_removed",
            "open_peak_completeness_invalidated",
            "metric_collector_not_configured",
        ],
    }


def permissions() -> list[str]:
    for name, entry in recovery.ENTRIES.items():
        path = Path(entry.path)
        if entry.required or path.exists():
            recovery.verify_entry(path, entry)
    checks = [
        ("sudo-app", "-r", str(recovery.DATABASE), True),
        ("sudo-app", "-w", str(recovery.DATABASE), True),
        ("sudo-deploy", "-r", str(recovery.DATABASE), False),
        ("sudo-app", "-r", "/etc/nginx/sudo-development.htpasswd", False),
        ("sudo-deploy", "-r", "/etc/nginx/sudo-development.htpasswd", False),
        ("www-data", "-r", "/etc/nginx/sudo-development.htpasswd", True),
        ("sudo-app", "-w", "/opt/sudo/current/release.env", False),
    ]
    for account, operation, path, expected in checks:
        result = subprocess.run(
            ["runuser", "-u", account, "--", "test", operation, path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        require(
            (result.returncode == 0) == expected and result.returncode in (0, 1),
            "unix_permissions_incorrect",
        )
    return [
        "file_ownership_modes",
        "application_db_access",
        "deployment_db_denied",
        "authentication_hash_isolation",
        "release_write_denied",
    ]


def configuration_identity() -> dict[str, str]:
    identities = {}
    for name, entry in recovery.ENTRIES.items():
        if name == "state.sqlite3":
            continue
        path = Path(entry.path)
        if entry.required or path.exists():
            identities[name] = hashlib.sha256(
                recovery.read_regular(path, recovery.CONFIG_LIMIT)
            ).hexdigest()
    return identities


def check_configuration_identity(expected: dict) -> None:
    require(
        configuration_identity() == expected.get("configuration"),
        "restored_configuration_or_credentials_differ",
    )


def guest_identity() -> dict:
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(re.fullmatch(r"[0-9a-f-]{36}", boot) is not None, "invalid_guest_boot_identity")
    memory = re.search(r"^MemTotal:\s+(\d+) kB$", Path("/proc/meminfo").read_text(), re.MULTILINE)
    require(memory is not None, "guest_memory_unknown")
    usage = os.statvfs("/srv/mirror")
    filesystem = recovery.command(["findmnt", "-n", "-o", "FSTYPE", "--mountpoint", "/srv/mirror"])
    require(filesystem == "ext4", "reduced_iso_filesystem_not_mounted")
    return {
        "boot_id": boot,
        "debian": "13",
        "pid1": "systemd",
        "virt": recovery.command(["systemd-detect-virt", "--vm"]),
        "filesystem": filesystem,
        "iso_storage_bytes": usage.f_blocks * usage.f_frsize,
        "memory_bytes": int(memory[1]) * 1024,
        "profile": "ci-reduced",
        "provenance": "fixture",
    }


def local_api_check(commit: str, expected: dict) -> list[str]:
    # API has no external listener; only the fixed guest loopback socket is queried here.
    for endpoint in ("readyz", "api/v1/version", "api/v1/status"):
        with urllib.request.urlopen("http://127.0.0.1:8000/" + endpoint, timeout=5) as response:
            require(response.status == 200, "restored_api_http_failure")
            data = json.loads(response.read(256 * 1024))
        if endpoint == "api/v1/version":
            require(data.get("commit") == commit, "restored_api_version_mismatch")
        if endpoint == "api/v1/status":
            require(
                len(data.get("packages", [])) == 6 and len(data.get("releases", [])) == 9,
                "restored_api_catalog_mismatch",
            )
            require(
                all(item["download_url"] is None for item in data["releases"]),
                "restored_api_advertises_missing_content",
            )
    metric = expected["metrics"]
    query = f"api/v1/metrics/history?period={metric['period']}&year={metric['year']}&month={metric['month']}"
    with urllib.request.urlopen("http://127.0.0.1:8000/" + query, timeout=5) as response:
        require(response.status == 200, "restored_history_api_http_failure")
        document = json.loads(response.read(512 * 1024))
    require(
        document.get("collector", {}).get("state") == "not_configured",
        "restored_history_collector_claims_live_health",
    )
    require(
        all(
            document.get("summary", {}).get(key) == metric[key]
            for key in ("requests", "download_bytes")
        ),
        "restored_history_api_totals_differ",
    )
    network = document.get("network", {})
    require(
        network.get("collector", {}).get("state") == "not_configured",
        "restored_network_collector_claims_live_health",
    )
    require(
        network.get("summary", {}).get("peak_egress_bytes_per_second") == 1250000.5
        and network.get("summary", {}).get("peak_ingress_bytes_per_second") == 2500000.25,
        "restored_network_api_peaks_differ",
    )
    return [
        "real_api_readiness",
        "real_api_version",
        "real_api_catalog",
        "real_api_missing_content_hidden",
        "real_api_historical_totals_preserved",
        "real_api_collector_not_configured",
        "real_api_network_history_preserved",
        "real_api_network_baseline_not_reused",
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("identity", "seed", "check-restored", "check-running"))
    parser.add_argument("--expected", "--output", dest="expected", required=True, type=Path)
    arguments = parser.parse_args()
    os.umask(0o077)
    try:
        commit = Path("/opt/sudo/current").resolve(strict=True).name
        recovery.verify_host("ci-reduced", commit)
        if arguments.command == "identity":
            result = guest_identity()
        elif arguments.command == "seed":
            require(not arguments.expected.exists(), "fixture_expected_file_already_exists")
            expected = seed_database(recovery.DATABASE)
            expected["configuration"] = configuration_identity()
            recovery.atomic_write(arguments.expected, json.dumps(expected, sort_keys=True).encode())
            result = {"counts": expected["counts"], "assertions": ["explicit_fixture_seeded"]}
        else:
            expected = recovery.checked_json(
                recovery.read_regular(arguments.expected, recovery.CONFIG_LIMIT, private=True)
            )
            require(
                expected.get("format") == 1 and expected.get("provenance") == "fixture",
                "fixture_expectations_invalid",
            )
            result = assert_restored_state(
                recovery.DATABASE, expected, recovered=arguments.command == "check-running"
            )
            check_configuration_identity(expected)
            result["assertions"] += ["configuration_and_credentials_restored"]
            result["assertions"] += permissions()
            if arguments.command == "check-running":
                result["assertions"] += local_api_check(commit, expected)
        print(
            json.dumps(
                {
                    "operation": arguments.command,
                    "result": "ok",
                    "profile": "ci-reduced",
                    "provenance": "fixture",
                    **result,
                },
                sort_keys=True,
            )
        )
        return 0
    except Exception as error:
        reason = (
            str(error)
            if isinstance(error, recovery.RecoveryError) and re.fullmatch(r"[a-z_]+", str(error))
            else "fixture_validation_failed"
        )
        print(json.dumps({"operation": arguments.command, "result": "failed", "reason": reason}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
