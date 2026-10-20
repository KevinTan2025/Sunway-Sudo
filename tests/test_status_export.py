from status_support import START, FakeClock, FakeRequester, healthy_routes

import csv
import io
import json

import pytest
from sudo_status import config, export
from sudo_status.collector import Collector
from sudo_status.probe import Reply
from sudo_status.store import Store, StoreError

FORMAL_DAYS = 14


def store_with_run(tmp_path, requester=None):
    store = Store(tmp_path / "status.sqlite3")
    instance = Collector(
        store, requester or FakeRequester(), clock=FakeClock(START), clock_state=lambda: True
    )
    store.start_run(instance.run_id, START - 30, "test", config.protocol_hash(), "test-host")
    return store, instance


def read_csv(path):
    return list(csv.DictReader(io.StringIO(path.read_text())))


def test_formal_window_has_exactly_20160_scheduled_slots_per_series(tmp_path):
    store = Store(tmp_path / "status.sqlite3")
    end = START + FORMAL_DAYS * 86400
    summary = export.export(
        store, tmp_path / "out", start=START, end=end, now=end + 5, name="formal"
    )
    assert summary["window"]["scheduled_slots_per_series"] == 20160
    assert summary["window"]["complete"] is True
    assert summary["files"]["samples.csv"]["rows"] == 20160 * len(config.SERIES)
    for series in config.SERIES:
        figures = summary["series"][series]
        assert figures["missing"] == figures["missing_by_reason"]["collector_down"] == 20160
        assert figures["conservative_availability_percent"] == 0.0
        assert figures["coverage_percent"] == 0.0
        assert figures["observed_availability_percent"] is None


def test_export_separates_success_failure_planned_and_derived_missing(tmp_path):
    routes = healthy_routes()
    failing = {"active": False}
    healthy_apt = routes[(config.ORIGIN_HOST, "HEAD", config.APT_PATH)]
    routes[(config.ORIGIN_HOST, "HEAD", config.APT_PATH)] = lambda family: (
        Reply(reason="connection_refused") if failing["active"] else healthy_apt(family)
    )
    store, instance = store_with_run(tmp_path, FakeRequester(routes))
    store.add_maintenance(START + 120, START + 240, "apt", "Planned cache restart", START - 60)
    for minute in range(5):
        failing["active"] = minute in (2, 3, 4)
        instance.step(START + minute * 60 + 1)
    # The collector stops; minutes 5-9 have no run and are derived as collector_down.
    summary = export.export(
        store, tmp_path / "out", start=START, end=START + 600, now=START + 600, name="test"
    )
    apt = summary["series"]["apt-v4"]
    assert (apt["success"], apt["failure_planned"], apt["failure_unplanned"]) == (2, 2, 1)
    assert apt["missing_by_reason"] == {"collector_down": 5}
    assert apt["planned_slots"] == 2
    assert apt["conservative_availability_percent"] == 20.0
    assert apt["coverage_percent"] == 50.0
    assert apt["observed_availability_percent"] == 40.0
    assert apt["availability_excluding_planned_percent"] == 25.0
    assert summary["series"]["readyz-v4"]["success"] == 5
    assert summary["series"]["readyz-v4"]["planned_slots"] == 0
    rows = read_csv(tmp_path / "out/samples.csv")
    assert len(rows) == 10 * len(config.SERIES)
    first = rows[0]
    assert (first["slot_utc"], first["series"], first["outcome"]) == (
        "2026-11-01T16:00:00Z",
        "readyz-v4",
        "success",
    )
    assert first["start_offset_ms"] == "1000" and first["commit"] == ""
    planned = [row for row in rows if row["series"] == "apt-v4" and row["planned"] == "1"]
    assert [row["slot_utc"][11:16] for row in planned] == ["16:02", "16:03"]
    incidents = read_csv(tmp_path / "out/incidents.csv")
    apt_runs = [row for row in incidents if row["series"] == "apt-v4"]
    assert [(row["kind"], row["start_utc"][11:16], row["slots"]) for row in apt_runs] == [
        ("failure", "16:02", "3"),
        ("missing", "16:05", "5"),
    ]
    assert apt_runs[0]["planned_slots"] == "2"
    assert summary["alignment"]["max_start_offset_ms"] == 1000
    assert summary["collector_runs"] == 1


def test_gaps_inside_a_run_are_no_record_and_partial_exports_are_marked(tmp_path):
    store, instance = store_with_run(tmp_path)
    instance.step(START)
    store.db.execute(
        "UPDATE runs SET last_slot = ? WHERE run_id = ?", (START + 120, instance.run_id)
    )
    summary = export.export(
        store, tmp_path / "out", start=START, end=START + 3600, now=START + 185, name="partial"
    )
    assert summary["window"]["settled_slots_per_series"] == 3
    assert summary["window"]["complete"] is False
    assert summary["series"]["iso-v6"]["missing_by_reason"] == {"no_record": 2}
    assert summary["series"]["iso-v6"]["conservative_availability_percent"] == pytest.approx(
        33.3333
    )


def test_export_is_deterministic(tmp_path):
    store, instance = store_with_run(tmp_path)
    for minute in range(3):
        instance.step(START + minute * 60)
    first = export.export(
        store, tmp_path / "a", start=START, end=START + 300, now=START + 900, name="x"
    )
    second = export.export(
        store, tmp_path / "b", start=START, end=START + 300, now=START + 999, name="x"
    )
    assert first == second
    for name in ("samples.csv", "incidents.csv", "controls.csv", "summary.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    assert (
        json.loads((tmp_path / "a/summary.json").read_text())["files"]["controls.csv"]["rows"] == 6
    )


def test_windows_and_maintenance_must_be_registered_in_advance(tmp_path):
    store = Store(tmp_path / "status.sqlite3")
    digest = config.protocol_hash()
    store.add_window("shakedown", START, START + 7 * 86400, digest, START - 1)
    with pytest.raises(StoreError, match="already_registered"):
        store.add_window("shakedown", START + 60, START + 120, digest, START - 1)
    with pytest.raises(StoreError, match="before_it_starts"):
        store.add_window("late", START, START + 60, digest, START)
    with pytest.raises(StoreError, match="whole_minutes"):
        store.add_window("odd", START + 30, START + 90, digest, 0)
    with pytest.raises(StoreError, match="invalid_window_name"):
        store.add_window("Formal Window", START, START + 60, digest, 0)
    with pytest.raises(StoreError, match="before_it_starts"):
        store.add_maintenance(START, START + 60, "all", "Too late", START + 1)
    with pytest.raises(StoreError, match="scope"):
        store.add_maintenance(START, START + 60, "mirror", "Unknown scope", 0)
    with pytest.raises(StoreError, match="reason"):
        store.add_maintenance(START, START + 60, "all", "line\nbreak", 0)
    assert store.add_maintenance(START, START + 60, "iso-v6", "Image rotation", 0) == 1
    with pytest.raises(Exception, match="append_only"):
        store.db.execute("DELETE FROM maintenance")
    with pytest.raises(Exception, match="append_only"):
        store.db.execute("UPDATE windows SET start_slot = 0")
