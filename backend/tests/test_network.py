from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import time
from threading import Thread

import pytest

from sudo_mirror import network
from sudo_mirror.config import Settings
from sudo_mirror.database import SCHEMA_VERSION, connect, initialize, transaction
from sudo_mirror.rollups import COUNTERS, history, save_with_rollups

NOW = datetime(2026, 10, 3, 12, tzinfo=timezone.utc).timestamp()
BOOT_A = "a01c7212-bc68-494a-b175-e621c11c01b8"
BOOT_B = "398c0179-4866-46dd-aea8-2d1f3a386e98"


@pytest.fixture(autouse=True)
def boot_identity(tmp_path, monkeypatch):
    path = tmp_path / "kernel-boot-id"
    path.write_bytes((BOOT_A + "\n").encode("ascii"))
    monkeypatch.setattr(network, "BOOT_ID_PATH", path)
    return path


def sample(offset=0, rx=1000, tx=2000, **changes):
    return replace(
        network.Sample(
            NOW + offset,
            10000 + offset,
            ("eth0",),
            {"eth0": {"rx": rx, "tx": tx}},
            NOW - 10000,
            boot_id=BOOT_A,
        ),
        **changes,
    )


def record(path, value):
    with transaction(path) as connection:
        network.record(connection, value)


def public(path, now=NOW + 120, **kwargs):
    with connect(path, readonly=True) as connection:
        return history(connection, now=now, **kwargs)["network"]


def test_actual_elapsed_rates_and_zero_are_distinct_from_missing(db_path):
    record(db_path, sample())
    assert public(db_path)["summary"]["peak_egress_bytes_per_second"] is None
    record(db_path, sample(60, 1600, 3200))
    record(db_path, sample(120, 1600, 3200))
    result = public(db_path)
    assert result["summary"]["peak_egress_bytes_per_second"] == 20
    assert result["summary"]["peak_ingress_bytes_per_second"] == 10
    assert result["summary"]["samples"] == 2
    assert result["summary"]["covered_seconds"] == 120
    assert result["days"][2]["state"] == "partial"
    assert result["days"][1]["peak_egress_bytes_per_second"] is None
    assert result["days"][3]["state"] == "future"
    assert "eth0" not in json.dumps(result)
    assert BOOT_A not in json.dumps(result)


def test_observed_zero_is_valid_rate(db_path):
    record(db_path, sample())
    record(db_path, sample(60))
    assert public(db_path)["summary"]["peak_egress_bytes_per_second"] == 0


def test_fractional_elapsed_and_multiple_selected_interfaces(db_path):
    first = sample(
        interfaces=("eth0", "eth1"),
        counters={"eth0": {"rx": 10, "tx": 20}, "eth1": {"rx": 30, "tx": 40}},
    )
    record(db_path, first)
    second = replace(
        first,
        observed_at=NOW + 60.5,
        monotonic_at=10060.5,
        counters={"eth0": {"rx": 110, "tx": 220}, "eth1": {"rx": 230, "tx": 440}},
    )
    record(db_path, second)
    assert public(db_path)["summary"]["peak_egress_bytes_per_second"] == pytest.approx(600 / 60.5)
    # A reset on one NIC must not be hidden by an increase on another NIC.
    record(
        db_path,
        replace(
            second,
            observed_at=NOW + 121,
            monotonic_at=10121,
            counters={"eth0": {"rx": 1, "tx": 2}, "eth1": {"rx": 9000, "tx": 9000}},
        ),
    )
    assert public(db_path, NOW + 121)["collector"]["reason"] == "counter_reset"
    assert public(db_path, NOW + 121)["summary"]["samples"] == 1


@pytest.mark.parametrize(
    "changed,reason",
    [
        ({"boot_id": BOOT_B, "boot_time": NOW - 5}, "boot_changed"),
        (
            {"interfaces": ("eth1",), "counters": {"eth1": {"rx": 1600, "tx": 3200}}},
            "interface_changed",
        ),
        ({"counters": {"eth0": {"rx": 999, "tx": 3200}}}, "counter_reset"),
        ({"monotonic_at": 10010}, "clock_changed"),
        ({"reason": "exporter_unavailable", "counters": None}, "exporter_unavailable"),
    ],
)
def test_discontinuities_do_not_create_peaks(db_path, changed, reason, boot_identity):
    record(db_path, sample())
    if "boot_id" in changed:
        boot_identity.write_bytes((changed["boot_id"] + "\n").encode("ascii"))
    record(db_path, replace(sample(60, 1600, 3200), **changed))
    result = public(db_path)
    assert result["summary"]["samples"] == 0
    assert result["summary"]["peak_egress_bytes_per_second"] is None
    assert result["collector"]["reason"] == reason


def test_gap_and_failure_require_fresh_baseline_then_resume(db_path):
    record(db_path, sample())
    record(db_path, sample(91, 9000, 9000))
    assert public(db_path)["collector"]["reason"] == "sample_gap"
    record(db_path, sample(151, 9600, 10200))
    assert public(db_path, NOW + 151)["summary"]["samples"] == 1
    record(db_path, sample(211, reason="interface_missing", counters=None))
    record(db_path, sample(271, 50000, 50000))
    assert public(db_path, NOW + 271)["collector"]["state"] == "baseline"
    record(db_path, sample(331, 50060, 50120))
    assert public(db_path, NOW + 331)["summary"]["samples"] == 2


def test_concurrent_duplicate_out_of_order_and_too_soon_do_not_double_count(db_path):
    record(db_path, sample())
    with ThreadPoolExecutor(4) as executor:
        list(executor.map(lambda _: record(db_path, sample(60, 1600, 3200)), range(12)))
    record(db_path, sample(30, 999999, 999999))
    record(db_path, sample(65, 999999, 999999))
    assert public(db_path)["summary"]["samples"] == 1
    record(db_path, sample(120, 2200, 4400))
    assert public(db_path)["summary"]["samples"] == 2
    assert public(db_path)["summary"]["peak_egress_bytes_per_second"] == 20


def test_midnight_interval_not_apportioned_and_month_year_aggregate(db_path):
    midnight = datetime(2026, 11, 1, tzinfo=timezone.utc).timestamp()
    for offset in (-90, -30, 30, 90):
        record(
            db_path,
            sample(offset, 100000 + offset * 2, 100000 + offset * 4, observed_at=midnight + offset),
        )
    october = public(db_path, midnight + 90, year=2026, month=10)
    november = public(db_path, midnight + 90, year=2026, month=11)
    yearly = public(db_path, midnight + 90, year=2026, period="year")
    assert october["summary"]["samples"] == november["summary"]["samples"] == 1
    assert yearly["summary"]["samples"] == 2
    assert yearly["summary"]["covered_seconds"] == 120
    assert "midnight_boundary" in october["days"][-1]["reasons"]
    assert "midnight_boundary" in november["days"][0]["reasons"]


def test_backward_clock_correction_resumes_and_rejects_pre_correction_writers(db_path):
    record(db_path, sample())
    record(db_path, sample(60, 1600, 3200))
    corrected = replace(sample(120, 2200, 4400), observed_at=NOW - 3480, boot_time=NOW - 13600)
    record(db_path, corrected)
    result = public(db_path, corrected.observed_at)
    assert result["collector"]["state"] == "baseline"
    assert result["collector"]["reason"] == "clock_changed"
    assert result["summary"]["samples"] == 1
    # These carry later wall times but older monotonic timestamps.
    record(db_path, sample(90, 999999, 999999))
    record(db_path, sample(100, reason="exporter_unavailable", counters=None, boot_time=None))
    with ThreadPoolExecutor(4) as executor:
        next_sample = replace(
            sample(180, 2800, 5600), observed_at=NOW - 3420, boot_time=NOW - 13600
        )
        list(executor.map(lambda _: record(db_path, next_sample), range(8)))
    result = public(db_path, next_sample.observed_at)
    assert result["collector"]["state"] == "observed"
    assert result["summary"]["samples"] == 2
    assert result["summary"]["peak_egress_bytes_per_second"] == 20
    assert result["summary"]["covered_seconds"] == 120


def test_backward_clock_failure_keeps_order_without_bridging_missing_counters(db_path):
    record(db_path, sample())
    record(db_path, sample(60, 1600, 3200))
    record(
        db_path,
        replace(
            sample(120, reason="exporter_unavailable", counters=None, boot_time=None),
            observed_at=NOW - 3480,
        ),
    )
    record(db_path, sample(90, 999999, 999999))
    assert public(db_path, NOW - 3480)["collector"]["state"] == "unavailable"
    record(db_path, replace(sample(180, 2800, 5600), observed_at=NOW - 3420))
    assert public(db_path, NOW - 3420)["collector"]["state"] == "baseline"
    assert public(db_path, NOW - 3420)["summary"]["samples"] == 1
    record(db_path, replace(sample(240, 3400, 6800), observed_at=NOW - 3360))
    result = public(db_path, NOW - 3360)
    assert result["collector"]["state"] == "observed"
    assert result["summary"]["samples"] == 2
    assert result["summary"]["peak_egress_bytes_per_second"] == 20


def test_new_boot_rebases_after_clock_correction_and_old_boot_cannot_rewind(db_path, boot_identity):
    record(db_path, sample())
    record(db_path, sample(60, 1600, 3200))
    rebooted = replace(
        sample(120, 100, 200),
        observed_at=NOW - 20000,
        monotonic_at=60,
        boot_time=NOW - 20060,
        boot_id=BOOT_B,
    )
    boot_identity.write_bytes((BOOT_B + "\n").encode("ascii"))
    record(db_path, rebooted)
    assert public(db_path, rebooted.observed_at)["collector"]["reason"] == "boot_changed"
    record(db_path, sample(180, 999999, 999999))
    next_sample = replace(
        rebooted,
        observed_at=NOW - 19940,
        monotonic_at=120,
        counters={"eth0": {"rx": 700, "tx": 1400}},
    )
    record(db_path, next_sample)
    result = public(db_path, next_sample.observed_at)
    assert result["collector"]["state"] == "observed"
    assert result["summary"]["samples"] == 2
    assert result["summary"]["peak_egress_bytes_per_second"] == 20


def test_baseline_without_stable_identity_cannot_form_a_rate(db_path):
    record(db_path, sample())
    with transaction(db_path) as connection:
        connection.execute("UPDATE network_baseline SET boot_id=NULL")
    record(db_path, sample(60, 999999, 999999))
    assert public(db_path)["collector"]["reason"] == "baseline_required"
    assert public(db_path)["summary"]["samples"] == 0
    record(db_path, sample(120, 1000059, 1000119))
    assert public(db_path)["summary"]["peak_egress_bytes_per_second"] == 2


def test_current_kernel_identity_rejects_sample_from_previous_boot_before_first_write(
    db_path, boot_identity
):
    boot_identity.write_bytes((BOOT_B + "\n").encode("ascii"))
    record(db_path, sample())
    record(db_path, sample(60, reason="exporter_unavailable", counters=None))
    with connect(db_path) as connection:
        assert connection.execute("SELECT count(*) FROM network_baseline").fetchone()[0] == 0


@pytest.mark.parametrize(
    "invalid", [b"", b"not-a-uuid", b"x" * 100, b"\xff", (BOOT_A + "\n\n").encode()]
)
def test_invalid_local_boot_identity_disables_sampling_without_exporter_read(
    invalid, boot_identity, monkeypatch, db_path
):
    boot_identity.write_bytes(invalid)

    def forbidden():
        raise AssertionError("Unidentified boot must not collect counters")

    monkeypatch.setattr(network, "_read_exporter", forbidden)
    result = network.collect(("eth0",))
    assert result.reason == "boot_identity_unavailable"
    record(db_path, result)
    assert public(db_path, result.observed_at)["collector"]["state"] == "unavailable"
    assert public(db_path, result.observed_at)["summary"]["samples"] == 0


def test_missing_local_boot_identity_cannot_bridge_rates(db_path, boot_identity):
    record(db_path, sample())
    boot_identity.unlink()
    record(db_path, sample(60, 900000, 900000))
    assert public(db_path)["collector"]["reason"] == "boot_identity_unavailable"
    boot_identity.write_bytes((BOOT_A + "\n").encode("ascii"))
    record(db_path, sample(120, 999999, 999999))
    assert public(db_path)["summary"]["samples"] == 0


def test_failed_first_read_on_new_boot_replaces_old_monotonic_watermark(db_path, boot_identity):
    record(db_path, sample())
    record(db_path, sample(60, 1600, 3200))
    boot_identity.write_bytes((BOOT_B + "\n").encode("ascii"))
    failed = replace(
        sample(120, reason="exporter_unavailable", counters=None, boot_time=None),
        observed_at=NOW - 20000,
        monotonic_at=60,
        boot_id=BOOT_B,
    )
    record(db_path, failed)
    assert public(db_path, failed.observed_at)["collector"]["state"] == "unavailable"
    first = replace(
        failed,
        reason=None,
        observed_at=NOW - 19940,
        monotonic_at=120,
        boot_time=NOW - 20060,
        counters={"eth0": {"rx": 100, "tx": 200}},
    )
    record(db_path, first)
    assert public(db_path, first.observed_at)["summary"]["samples"] == 1
    second = replace(
        first,
        observed_at=NOW - 19880,
        monotonic_at=180,
        counters={"eth0": {"rx": 700, "tx": 1400}},
    )
    record(db_path, second)
    assert public(db_path, second.observed_at)["summary"]["samples"] == 2


def test_stale_and_restored_history_preserved_without_old_host_baseline(db_path):
    record(db_path, sample())
    record(db_path, sample(60, 1600, 3200))
    assert public(db_path, NOW + 241)["collector"]["state"] == "stale"
    with transaction(db_path) as connection:
        connection.execute("DELETE FROM network_baseline")
    result = public(db_path)
    assert result["collector"]["state"] == "not_configured"
    assert result["summary"]["samples"] == 1
    record(db_path, sample(120, 9999999, 9999999, boot_time=NOW + 1))
    assert public(db_path)["summary"]["samples"] == 1
    record(db_path, sample(180, 10000059, 10000119, boot_time=NOW + 1))
    assert public(db_path, NOW + 180)["summary"]["samples"] == 2


def test_clock_correction_never_projects_observed_future_days(db_path):
    record(db_path, sample())
    record(db_path, sample(60, 1600, 3200))
    result = public(db_path, NOW - 86400)
    day = result["days"][2]
    assert day["state"] == "future" and day["samples"] == 0
    assert day["peak_egress_bytes_per_second"] is None
    assert result["collector"]["state"] == "stale"


def test_schema4_migration_preserves_daily_log_history(tmp_path):
    path = tmp_path / "previous.sqlite3"
    initialize(path)
    with connect(path) as connection:
        connection.execute(
            "INSERT INTO metric_daily(day,source,counters) VALUES('2026-10-01','nginx-apt',?)",
            (json.dumps(dict.fromkeys(COUNTERS, 42)),),
        )
        connection.execute("DROP TABLE network_baseline")
        connection.execute("DROP TABLE network_daily")
        connection.execute("PRAGMA user_version=4")
        connection.commit()
    initialize(path)
    with connect(path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 5
        assert (
            json.loads(connection.execute("SELECT counters FROM metric_daily").fetchone()[0])[
                "requests"
            ]
            == 42
        )
        assert connection.execute("SELECT count(*) FROM network_daily").fetchone()[0] == 0


def test_network_and_log_writes_share_one_rollback_transaction(db_path, tmp_path):
    sources = {name: tmp_path / f"{name}.log" for name in ("nginx-apt", "nginx-iso", "acng")}
    for path in sources.values():
        path.write_bytes(b"")
    snapshot = {"generated_at": NOW}
    save_with_rollups(db_path, snapshot, sources)
    with connect(db_path) as connection:
        assert connection.execute("SELECT count(*) FROM network_baseline").fetchone()[0] == 0
    with pytest.raises(TypeError):
        save_with_rollups(
            db_path, {"generated_at": NOW + 1, "bad": object()}, sources, network_sample=sample()
        )
    with connect(db_path) as connection:
        assert connection.execute("SELECT count(*) FROM network_baseline").fetchone()[0] == 0
        assert (
            connection.execute("SELECT last_collected FROM metric_rollup_state").fetchone()[0]
            == NOW
        )


@pytest.mark.parametrize(
    "value",
    [
        "lo",
        "eth0,eth0",
        " eth0",
        "eth0,",
        "eth0/../../",
        "x" * 16,
        ",".join(f"eth{i}" for i in range(9)),
    ],
)
def test_interface_configuration_rejects_ambiguous_or_unsafe_values(value, monkeypatch):
    with pytest.raises(ValueError):
        network.parse_interfaces(value)
    monkeypatch.setenv("SUDO_NETWORK_INTERFACES", value)
    with pytest.raises(ValueError):
        Settings.from_env()


def payload(rx="1000", tx="2000"):
    return (
        "node_boot_time_seconds 1000000000\n"
        f'node_network_receive_bytes_total{{device="eth0"}} {rx}\n'
        f'node_network_transmit_bytes_total{{device="eth0"}} {tx}\n'
    ).encode()


@pytest.mark.parametrize("value", ["NaN", "+Inf", "-1", "0.1", str(2**53)])
def test_invalid_network_counters_rejected(value):
    with pytest.raises(ValueError):
        network.parse_exporter(payload(rx=value), ("eth0",), NOW)


def test_duplicate_selected_counter_and_missing_interface_rejected():
    with pytest.raises(ValueError):
        network.parse_exporter(
            payload() + b'node_network_receive_bytes_total{device="eth0"} 4\n', ("eth0",), NOW
        )
    with pytest.raises(LookupError):
        network.parse_exporter(payload(), ("eth1",), NOW)


def test_unconfigured_does_not_open_network(monkeypatch, db_path):
    def forbidden():
        raise AssertionError("Unconfigured collection must not connect")

    monkeypatch.setattr(network, "_read_exporter", forbidden)
    result = network.collect(())
    record(db_path, result)
    assert public(db_path, result.observed_at)["collector"]["state"] == "not_configured"


def test_unavailable_baseline_cannot_bridge_an_unmeasured_interval(db_path):
    record(db_path, sample())
    record(db_path, sample(60, reason="exporter_unavailable", counters=None))
    record(db_path, sample(120, 900000, 900000))
    result = public(db_path)
    assert result["summary"]["samples"] == 0
    assert result["collector"]["state"] == "baseline"


@pytest.fixture
def exporter(monkeypatch):
    data = {"status": 200, "body": payload(), "headers": {}}
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.path, self.headers.get("Authorization")))
            self.send_response(data["status"])
            for key, value in data["headers"].items():
                self.send_header(key, value)
            self.end_headers()
            if data.get("delay"):
                time.sleep(data["delay"])
            try:
                self.wfile.write(data["body"])
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    original = http.client.HTTPConnection

    def connection(host, port, timeout):
        assert (host, port) == ("127.0.0.1", 9100)
        return original(host, server.server_port, timeout=timeout)

    monkeypatch.setattr(network.http.client, "HTTPConnection", connection)
    monkeypatch.setenv("HTTP_PROXY", "http://invalid.example:1")
    try:
        yield data, requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_real_http_transport_fixed_endpoint_no_proxy_and_no_credentials(exporter):
    _, requests = exporter
    result = network.collect(("eth0",))
    assert result.reason is None and result.counters["eth0"]["tx"] == 2000
    assert result.boot_id == BOOT_A
    assert requests == [("/metrics", None)]


@pytest.mark.parametrize(
    "status,headers,body,reason",
    [
        (302, {"Location": "http://invalid.example/secret"}, b"", "exporter_unavailable"),
        (503, {}, b"private error", "exporter_unavailable"),
        (200, {"Content-Length": str(network.READ_LIMIT + 1)}, b"", "invalid_exporter_data"),
        (200, {}, b"x" * (network.READ_LIMIT + 1), "invalid_exporter_data"),
        (200, {"Content-Encoding": "gzip"}, b"bad", "exporter_unavailable"),
        (200, {}, b"private text", "invalid_exporter_data"),
        (200, {"Content-Length": "9999"}, payload(), "invalid_exporter_data"),
    ],
    ids=(
        "redirect",
        "unavailable",
        "declared_limit",
        "stream_limit",
        "encoded",
        "malformed",
        "truncated",
    ),
)
def test_real_http_failure_boundaries(exporter, status, headers, body, reason):
    data, requests = exporter
    data.update(status=status, headers=headers, body=body)
    result = network.collect(("eth0",))
    assert result.reason == reason
    assert result.boot_id == BOOT_A
    assert requests == [("/metrics", None)]


def test_real_http_read_timeout_is_unavailable(exporter, monkeypatch):
    data, _ = exporter
    data["delay"] = 0.3
    monkeypatch.setattr(network, "TIMEOUT", 0.05)
    assert network.collect(("eth0",)).reason == "exporter_unavailable"


def test_full_leap_year_history_bound(db_path):
    start = datetime(2024, 1, 1, tzinfo=timezone.utc)
    log_reasons = [
        "collection_gap",
        "recovery_gap",
        "initial_partial",
        "rotation_gap",
        "compressed_rotation_gap",
        "stream_reset",
        "invalid_record",
        "pending_record",
        "read_limit",
        "outside_retention",
        "source_unavailable",
        "late_peak_record",
    ]
    with transaction(db_path) as connection:
        for offset in range(366):
            day = (start + timedelta(days=offset)).date().isoformat()
            connection.execute(
                "INSERT INTO network_daily(day,samples,covered_seconds,peak_egress,peak_ingress,reasons) VALUES(?,1440,86340,1234567890.1234567,1234567890.1234567,?)",
                (day, json.dumps(sorted(network.REASONS))),
            )
            for source in ("nginx-apt", "nginx-iso", "acng"):
                connection.execute(
                    "INSERT INTO metric_daily(day,source,observed,counters,reasons) VALUES(?,?,1,?,?)",
                    (
                        day,
                        source,
                        json.dumps(dict.fromkeys(COUNTERS, 2**53 - 1)),
                        json.dumps(log_reasons),
                    ),
                )
    with connect(db_path) as connection:
        result = history(connection, period="year", year=2024, now=NOW)
    encoded = json.dumps(result, separators=(",", ":")).encode()
    assert len(result["network"]["days"]) == 366
    assert len(encoded) < 512 * 1024
    print(f"full_year_history_bytes={len(encoded)}")
