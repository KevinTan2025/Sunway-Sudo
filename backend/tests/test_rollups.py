from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from sudo_mirror.api import create_app
from sudo_mirror.config import Settings
from sudo_mirror.database import SCHEMA_VERSION, connect, initialize, transaction
from sudo_mirror import rollups


NOW = datetime(2026, 10, 2, 12, tzinfo=timezone.utc).timestamp()


@pytest.fixture
def sources(tmp_path):
    paths = dict(
        zip(rollups.SOURCES, (tmp_path / name for name in ("apt.log", "iso.log", "cache.log")))
    )
    for path in paths.values():
        path.write_bytes(b"")
    return paths


def line(when=NOW, amount=100, method="GET", code=200):
    stamp = datetime.fromtimestamp(when, timezone.utc).isoformat()
    return f"{stamp} {method} {code} {amount} 0.1\n".encode()


def append(path, data):
    with path.open("ab") as stream:
        stream.write(data)


def collect(db, sources, now=NOW):
    rollups.save_with_rollups(db, {"generated_at": now, "fixture": True}, sources)


def report(db, now=NOW, **options):
    with connect(db, readonly=True) as connection:
        return rollups.history(connection, now=now, **options)


def today(db, now=NOW):
    return next(day for day in report(db, now)["days"] if day["date"] == "2026-10-02")


def test_repeated_collection_reopen_and_older_snapshot_never_double_count(db_path, sources):
    sources["nginx-apt"].write_bytes(
        line() + line(amount=9, method="HEAD") + line(amount=20, code=404)
    )
    sources["nginx-iso"].write_bytes(line(amount=300, code=206))
    sources["acng"].write_bytes(f"{int(NOW)}|I|10\n{int(NOW)}|O|30\n".encode())
    collect(db_path, sources)
    collect(db_path, sources)  # identical timestamp is a no-op
    collect(db_path, sources, NOW - 1)
    collect(db_path, sources, NOW + 60)  # independent connection, same bytes
    day = today(db_path, NOW + 60)
    assert (day["requests"], day["download_bytes"], day["http_4xx"], day["http_5xx"]) == (
        4,
        400,
        1,
        0,
    )
    assert day["peak_completed_bytes_per_second"] == 400
    assert day["state"] == "partial" and day["observed_sources"] == 3
    assert "initial_partial" in day["reasons"]
    with connect(db_path) as connection:
        counters = json.loads(
            connection.execute("SELECT counters FROM metric_daily WHERE source='acng'").fetchone()[
                0
            ]
        )
        assert counters["incoming_records"] == 1 and counters["served_bytes"] == 30
        assert connection.execute("SELECT count(*) FROM metric_cursors").fetchone()[0] == 3


def test_rename_rotation_reads_old_tail_and_new_file_once(db_path, sources):
    path = sources["nginx-apt"]
    path.write_bytes(line(amount=10))
    collect(db_path, sources)
    append(path, line(NOW + 1, 20))
    rotated = Path(str(path) + ".1")
    path.rename(rotated)
    path.write_bytes(line(NOW + 2, 30))
    collect(db_path, sources, NOW + 3)
    collect(db_path, sources, NOW + 4)
    assert today(db_path, NOW + 4)["download_bytes"] == 60
    assert "rotation_gap" not in today(db_path, NOW + 4)["reasons"]
    rotated.unlink()
    path.rename(rotated)
    path.write_bytes(line(NOW + 5, 40))
    collect(db_path, sources, NOW + 6)
    assert today(db_path, NOW + 6)["download_bytes"] == 100


@pytest.mark.parametrize("predecessor_unchanged", [True, False])
def test_retired_inode_reuse_requires_verified_active_predecessor(
    db_path, sources, monkeypatch, predecessor_unchanged
):
    path = sources["nginx-apt"]
    path.write_bytes(line(amount=10))
    collect(db_path, sources)
    first_metadata = path.stat()
    rotated = Path(str(path) + ".1")
    path.rename(rotated)
    path.write_bytes(line(NOW + 1, 20))
    collect(db_path, sources, NOW + 2)
    rotated.unlink()
    path.rename(rotated)
    if not predecessor_unchanged:
        rotated.write_bytes(line(NOW + 1, 99))
    path.write_bytes(line(NOW + 3, 30))
    # Real files and anchors; only inode allocation is controlled so this
    # Linux-observed case is deterministic on Windows and other filesystems.
    original = rollups._open

    def reused_inode(candidate):
        stream, metadata = original(candidate)
        if candidate == path:
            metadata = SimpleNamespace(
                st_dev=first_metadata.st_dev, st_ino=first_metadata.st_ino, st_size=metadata.st_size
            )
        return stream, metadata

    monkeypatch.setattr(rollups, "_open", reused_inode)
    collect(db_path, sources, NOW + 4)
    collect(db_path, sources, NOW + 5)
    day = today(db_path, NOW + 5)
    assert day["download_bytes"] == (60 if predecessor_unchanged else 30)
    assert ("stream_reset" in day["reasons"]) is not predecessor_unchanged


def test_matching_retired_file_moved_back_is_not_replayed(db_path, sources, monkeypatch):
    path = sources["nginx-apt"]
    first = line(amount=10)
    path.write_bytes(first)
    collect(db_path, sources)
    first_metadata = path.stat()
    rotated = Path(str(path) + ".1")
    path.rename(rotated)
    path.write_bytes(line(NOW + 1, 20))
    collect(db_path, sources, NOW + 2)
    rotated.unlink()
    path.rename(rotated)
    path.write_bytes(first + line(NOW + 3, 30))
    original = rollups._open

    def retired_identity(candidate):
        stream, metadata = original(candidate)
        if candidate == path:
            metadata = SimpleNamespace(
                st_dev=first_metadata.st_dev, st_ino=first_metadata.st_ino, st_size=metadata.st_size
            )
        return stream, metadata

    monkeypatch.setattr(rollups, "_open", retired_identity)
    collect(db_path, sources, NOW + 4)
    assert today(db_path, NOW + 4)["download_bytes"] == 60


@pytest.mark.parametrize("replacement", [b"", line(amount=888) + line(amount=999)])
def test_copytruncate_or_anchor_mismatch_baselines_without_recount(db_path, sources, replacement):
    path = sources["nginx-apt"]
    path.write_bytes(line(amount=100))
    collect(db_path, sources)
    path.write_bytes(replacement)
    collect(db_path, sources, NOW + 1)
    append(path, line(NOW + 2, 7))
    collect(db_path, sources, NOW + 3)
    day = today(db_path, NOW + 3)
    assert day["download_bytes"] == 107
    assert {"stream_reset", "collection_gap"} <= set(day["reasons"])
    assert day["peak_completed_bytes_per_second"] is None


def test_missing_rotation_and_compression_mark_gap_and_skip_ambiguous_records(db_path, sources):
    path = sources["nginx-apt"]
    path.write_bytes(line(amount=10))
    collect(db_path, sources)
    path.rename(Path(str(path) + ".2"))  # retain inode to prevent OS inode reuse
    Path(str(path) + ".1.gz").write_bytes(b"not read or decompressed")
    path.write_bytes(line(amount=1000))
    collect(db_path, sources, NOW + 1)
    append(path, line(NOW + 2, 7))
    collect(db_path, sources, NOW + 3)
    day = today(db_path, NOW + 3)
    assert day["download_bytes"] == 17
    assert {"rotation_gap", "compressed_rotation_gap"} <= set(day["reasons"])


def test_partial_line_and_future_writer_record_are_deferred(db_path, sources):
    path = sources["nginx-apt"]
    record = line()
    path.write_bytes(record[:-2])
    collect(db_path, sources)
    assert today(db_path)["requests"] == 0
    append(path, record[-2:] + line(NOW + 1, 7))
    collect(db_path, sources, NOW + 0.5)
    assert today(db_path, NOW + 0.5)["download_bytes"] == 100
    collect(db_path, sources, NOW + 2)
    assert today(db_path, NOW + 2)["download_bytes"] == 107


def test_bounded_reader_catches_up_without_duplicate_records(db_path, sources, monkeypatch):
    monkeypatch.setattr(rollups, "READ_LIMIT", len(line()) * 2)
    sources["nginx-apt"].write_bytes(line() * 5)
    for index in range(4):
        collect(db_path, sources, NOW + index)
    assert today(db_path, NOW + 4)["requests"] == 5
    assert "read_limit" in today(db_path, NOW + 4)["reasons"]


def test_one_failed_source_is_unknown_but_other_sources_are_durable(db_path, sources):
    sources["nginx-apt"].unlink()
    sources["nginx-iso"].write_bytes(line(amount=77))
    collect(db_path, sources)
    day = today(db_path)
    assert day["observed_sources"] == 2 and day["download_bytes"] == 77
    assert "source_unavailable" in day["reasons"]
    collect(db_path, sources, NOW + 301)
    # One missing source must not advertise a complete combined peak.
    assert today(db_path, NOW + 301)["peak_completed_bytes_per_second"] is None
    with connect(db_path) as connection:
        assert (
            connection.execute(
                "SELECT peak_bytes FROM metric_daily WHERE source='nginx-iso'"
            ).fetchone()[0]
            == 77
        )


def test_missing_is_null_observed_empty_is_zero_and_future_is_distinct(db_path, sources):
    document = report(db_path)
    assert document["summary"]["requests"] is None
    assert document["collector"]["state"] == "not_configured"
    collect(db_path, sources)
    document = report(db_path)
    assert document["days"][0]["state"] == "missing" and document["days"][0]["requests"] is None
    assert document["days"][1]["state"] == "partial" and document["days"][1]["requests"] == 0
    assert document["days"][2]["state"] == "future" and document["days"][2]["requests"] is None
    assert document["summary"]["observed_days"] == 1
    assert document["collector"]["state"] == "observed"
    assert report(db_path, NOW + 181)["collector"]["state"] == "stale"


def test_utc_day_coverage_and_year_leap_bounds(db_path, sources):
    start = datetime(2026, 10, 2, tzinfo=timezone.utc).timestamp()
    collect(db_path, sources, start - 1)
    append(sources["nginx-apt"], line(start - 0.5, 8) + line(start + 1, 12))
    collect(db_path, sources, start + 2)
    collect(db_path, sources, start + 86400)
    day = today(db_path, start + 86400)
    assert day["state"] == "complete" and day["download_bytes"] == 12
    document = report(db_path, start + 86400, period="year", year=2026)
    assert len(document["days"]) == 365 and document["summary"]["download_bytes"] == 20
    assert document["summary"]["complete_days"] == 1
    assert len(report(db_path, period="year", year=2024)["days"]) == 366
    assert len(report(db_path, year=2024, month=2)["days"]) == 29


@pytest.mark.parametrize("period", ["month", "year"])
def test_clock_correction_excludes_retained_future_rows_from_values_and_totals(
    db_path, sources, period
):
    future = NOW + 86400
    sources["nginx-apt"].write_bytes(line(future, 300))
    sources["nginx-iso"].write_bytes(line(future, 700, code=206))
    collect(db_path, sources, future + 1)
    document = report(db_path, NOW, period=period)
    day = next(day for day in document["days"] if day["date"] == "2026-10-03")
    assert day["state"] == "future"
    assert day["observed_sources"] == 0
    assert day["reasons"] == []
    assert day["peak_completed_bytes_per_second"] is None
    assert not day["peak_complete"]
    for counter in rollups.PUBLIC_COUNTERS:
        assert day[counter] is None
        assert document["summary"][counter] is None
    assert document["summary"]["observed_days"] == 0
    assert document["summary"]["coverage"] == "missing"
    # Hiding a future day must not delete its durable observations.
    restored_time = report(db_path, future + 1, period=period)
    assert restored_time["summary"]["requests"] == 2
    assert restored_time["summary"]["download_bytes"] == 1000
    assert restored_time["summary"]["peak_completed_bytes_per_second"] == 1000


def test_cross_midnight_source_failure_does_not_create_false_complete_day(
    db_path, sources, monkeypatch
):
    start = datetime(2026, 10, 2, tzinfo=timezone.utc).timestamp()
    collect(db_path, sources, start - 60)
    original = rollups._open

    def unavailable(path):
        if path == sources["nginx-apt"]:
            raise OSError("fixture transient source access failure")
        return original(path)

    with monkeypatch.context() as patch:
        patch.setattr(rollups, "_open", unavailable)
        collect(db_path, sources, start - 10)
    collect(db_path, sources, start + 10)
    collect(db_path, sources, start + 86400)
    day = today(db_path, start + 86400)
    assert day["state"] == "partial" and "collection_gap" in day["reasons"]
    assert day["download_bytes"] == 0 and day["peak_completed_bytes_per_second"] is None


def test_peaks_combine_sources_and_polls_but_late_closed_second_invalidates_peak(db_path, sources):
    sources["nginx-apt"].write_bytes(line(amount=10))
    collect(db_path, sources)
    append(sources["nginx-iso"], line(amount=25))
    collect(db_path, sources, NOW + 60)
    assert today(db_path, NOW + 60)["peak_completed_bytes_per_second"] == 35
    collect(db_path, sources, NOW + 301)
    assert today(db_path, NOW + 301)["peak_completed_bytes_per_second"] == 35
    with connect(db_path) as connection:
        assert connection.execute("SELECT count(*) FROM metric_peak_buckets").fetchone()[0] == 0
    append(sources["nginx-apt"], line(amount=5))
    collect(db_path, sources, NOW + 302)
    day = today(db_path, NOW + 302)
    assert day["download_bytes"] == 40 and day["peak_completed_bytes_per_second"] is None
    assert day["peak_complete"] is False
    assert "late_peak_record" in day["reasons"]


def test_atomic_failure_rolls_back_counters_cursors_and_snapshot(db_path, sources):
    sources["nginx-apt"].write_bytes(line())
    with transaction(db_path) as connection:
        connection.execute(
            "CREATE TRIGGER test_fault BEFORE INSERT ON runtime_snapshots BEGIN SELECT RAISE(ABORT,'test fault'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        collect(db_path, sources)
    with transaction(db_path) as connection:
        for table in (
            "metric_daily",
            "metric_cursors",
            "metric_peak_buckets",
            "metric_rollup_state",
            "runtime_snapshots",
        ):
            assert connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        connection.execute("DROP TRIGGER test_fault")
    collect(db_path, sources)
    assert today(db_path)["requests"] == 1


def test_snapshot_failure_does_not_leak_partial_single_source_counters(
    db_path, sources, monkeypatch
):
    sources["nginx-apt"].write_bytes(line())
    original = rollups._anchor
    calls = 0

    def fail_at_anchor(stream, offset):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("fixture file changed")
        return original(stream, offset)

    monkeypatch.setattr(rollups, "_anchor", fail_at_anchor)
    collect(db_path, sources)
    assert today(db_path)["requests"] == 0
    collect(db_path, sources, NOW + 1)
    assert today(db_path, NOW + 1)["requests"] == 1


def test_invalid_private_line_never_enters_database_or_api(db_path, sources):
    secret = b"192.0.2.99 /secret-url Authorization private-password\n"
    sources["nginx-apt"].write_bytes(secret + line())
    collect(db_path, sources)
    with connect(db_path) as connection:
        dump = "\n".join(connection.iterdump())
    for value in ("192.0.2.99", "/secret-url", "private-password"):
        assert value not in dump
    assert today(db_path)["requests"] == 1
    assert "invalid_record" in today(db_path)["reasons"]


def test_long_invalid_record_is_bounded_and_later_appends_remain_readable(db_path, sources):
    sources["nginx-apt"].write_bytes(b"x" * 20000 + b"\n")
    collect(db_path, sources)
    append(sources["nginx-apt"], line(NOW + 1, 11))
    collect(db_path, sources, NOW + 2)
    assert today(db_path, NOW + 2)["download_bytes"] == 11
    assert "invalid_record" in today(db_path, NOW + 2)["reasons"]


def test_symlink_sources_are_not_followed(db_path, sources, tmp_path):
    target = tmp_path / "private.log"
    target.write_bytes(line())
    sources["nginx-apt"].unlink()
    try:
        sources["nginx-apt"].symlink_to(target)
    except OSError:
        pytest.skip("OS does not permit test symlinks")
    collect(db_path, sources)
    assert today(db_path)["observed_sources"] == 2
    assert today(db_path)["download_bytes"] == 0
    assert "source_unavailable" in today(db_path)["reasons"]


def test_peak_open_buckets_are_bounded_to_five_minutes(db_path, sources):
    sources["nginx-apt"].write_bytes(
        b"".join(line(NOW - seconds, seconds + 1) for seconds in range(1000))
    )
    collect(db_path, sources)
    with connect(db_path) as connection:
        assert connection.execute("SELECT count(*) FROM metric_peak_buckets").fetchone()[0] == 300
    assert today(db_path)["peak_completed_bytes_per_second"] == 1000


def test_collector_cli_requires_fixed_source_set_and_writes_rollups(
    db_path, sources, monkeypatch, capsys
):
    import sys
    from sudo_mirror.cli import main

    monkeypatch.setenv("SUDO_DB_PATH", str(db_path))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "sudo-mirror",
            "collect",
            "metrics",
            "--rollup",
            "--nginx-log",
            str(sources["nginx-apt"]),
            "--nginx-log",
            str(sources["nginx-iso"]),
            "--acng-log",
            str(sources["acng"]),
        ],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["generated_at"] > 0
    with connect(db_path) as connection:
        assert connection.execute("SELECT count(*) FROM metric_cursors").fetchone()[0] == 3
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "sudo-mirror",
            "collect",
            "metrics",
            "--rollup",
            "--nginx-log",
            str(sources["nginx-apt"]),
            "--acng-log",
            str(sources["acng"]),
        ],
    )
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 1
    assert str(sources["nginx-apt"]) not in capsys.readouterr().err


def test_schema_three_migrates_without_destroying_business_data(db_path):
    with transaction(db_path) as connection:
        for table in (
            "metric_daily",
            "metric_cursors",
            "metric_peak_buckets",
            "metric_rollup_state",
        ):
            connection.execute(f"DROP TABLE {table}")
        connection.execute("PRAGMA user_version=3")
        connection.execute("UPDATE packages SET health='degraded' WHERE id='debian-11-amd64'")
    initialize(db_path)
    initialize(db_path)
    with connect(db_path) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert (
            connection.execute("SELECT health FROM packages WHERE id='debian-11-amd64'").fetchone()[
                0
            ]
            == "degraded"
        )
        assert connection.execute("SELECT count(*) FROM metric_daily").fetchone()[0] == 0


def test_history_api_is_bounded_readonly_private_and_unavailable_on_missing_db(
    db_path, sources, tmp_path
):
    collect(db_path, sources)
    with TestClient(create_app(Settings(db_path))) as client:
        response = client.get("/api/v1/metrics/history?period=month&year=2026&month=10")
        assert response.status_code == 200 and len(response.json()["days"]) == 31
        for value in (str(sources["nginx-apt"]), "identity", "anchor", "inode", "state.sqlite3"):
            assert value not in response.text
        assert client.get("/api/v1/metrics/history?period=year&year=2024").status_code == 200
        for query in ("period=century", "year=1969", "year=2101", "month=0", "month=13"):
            assert client.get("/api/v1/metrics/history?" + query).status_code == 422
        assert client.post("/api/v1/metrics/history").status_code == 405
    missing = tmp_path / "missing.sqlite3"
    with TestClient(create_app(Settings(missing))) as client:
        response = client.get("/api/v1/metrics/history")
        assert response.status_code == 503 and str(missing) not in response.text
    assert not missing.exists()
