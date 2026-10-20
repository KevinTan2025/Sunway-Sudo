from status_support import START, FakeClock, FakeRequester, healthy_routes

import json
import re

from sudo_status import config, page
from sudo_status.collector import Collector
from sudo_status.probe import Reply
from sudo_status.store import Store


def observed(tmp_path, routes=None, minutes=3):
    store = Store(tmp_path / "status.sqlite3")
    instance = Collector(
        store, FakeRequester(routes), clock=FakeClock(START), clock_state=lambda: True
    )
    store.start_run(instance.run_id, START, "test", config.protocol_hash(), "test-host")
    for minute in range(minutes):
        instance.step(START + minute * 60)
    return store


def test_empty_page_says_nothing_has_been_observed(tmp_path):
    store = Store(tmp_path / "status.sqlite3")
    page.render(store, tmp_path / "public", START)
    html = (tmp_path / "public/index.html").read_text()
    assert "No observation has been recorded yet." in html
    assert "<script" not in html
    data = json.loads((tmp_path / "public/status.json").read_text())
    assert data["last_observation_utc"] is None
    assert {group["families"]["v4"]["state"] for group in data["groups"]} == {"no_data"}


def test_page_reports_current_state_since_and_the_reported_release(tmp_path):
    routes = healthy_routes()
    routes[(config.ORIGIN_HOST, "HEAD", config.APT_PATH)] = lambda family: (
        Reply(reason="connection_refused")
        if family == "v6"
        else Reply(status=200, headers={"content-length": "255850"})
    )
    store = observed(tmp_path, routes)
    data = page.render(store, tmp_path / "public", START + 150)
    states = {group["id"]: group["families"] for group in data["groups"]}
    assert states["website"]["v4"]["state"] == "up"
    assert states["apt"]["v4"]["state"] == "up"
    assert states["apt"]["v6"] == {"state": "down", "since": START}
    html = (tmp_path / "public/index.html").read_text()
    assert html.count('class="badge tone-danger">Down<') == 1
    assert "v0.3.0-prod.5" in html and "f8de9ed7f138" in html
    assert "the status collector itself is not reporting" in html
    assert '<meta http-equiv="refresh" content="60">' in html
    assert "<script" not in html


def test_stale_collector_shows_no_data_rather_than_old_results(tmp_path):
    store = observed(tmp_path)
    data = page.render(store, tmp_path / "public", START + 120 + page.STALE_AFTER + 1)
    assert data["fresh"] is False
    assert {
        family["state"] for group in data["groups"] for family in group["families"].values()
    } == {"no_data"}


def test_history_never_draws_missing_minutes_as_successful(tmp_path):
    store = observed(tmp_path, minutes=2)
    store.write_slot(
        store.runs()[0]["run_id"],
        START + 600,
        [
            {
                "slot": START + 600,
                "series": series,
                "outcome": "success",
                "reason": "ok",
                "run_id": store.runs()[0]["run_id"],
                "recorded_at": START + 600,
            }
            for series in config.SERIES
        ],
    )
    data = page.render(store, tmp_path / "public", START + 620)
    current_hour = data["hourly"][0]["cells"][-1]
    assert (current_hour["success"], current_hour["missing"]) == (6, 16)
    html = (tmp_path / "public/index.html").read_text()
    assert "3 successful, 0 failed, 8 missing" in html
    assert 'class="cell missing"' in html
    assert "no scheduled checks yet" in html


def test_page_escapes_registered_text_and_includes_only_available_fonts(tmp_path):
    store = observed(tmp_path, minutes=1)
    store.add_maintenance(START + 600, START + 1200, "all", "<script>alert(1)</script>", START)
    public = tmp_path / "public"
    (public / "fonts").mkdir(parents=True)
    (public / "fonts/inter-latin-wght-normal.woff2").write_bytes(b"font")
    page.render(store, public, START + 30)
    html = (public / "index.html").read_text()
    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "url('/fonts/inter-latin-wght-normal.woff2')" in html
    assert "jetbrains-mono-latin-wght-normal.woff2" not in html
    assert not re.search(r"\son[a-z]+=", html)


def test_window_progress_uses_scheduled_minutes(tmp_path):
    store = observed(tmp_path, minutes=0)
    store.add_window("formal", START + 60, START + 60 + 14 * 86400, config.protocol_hash(), START)
    upcoming = page.render(store, tmp_path / "public", START)["window"]
    assert upcoming["state"] == "upcoming" and upcoming["scheduled"] == 20160
    instance = Collector(store, FakeRequester(), clock=FakeClock(START), clock_state=lambda: True)
    store.start_run(instance.run_id, START, "test", config.protocol_hash(), "test-host")
    for minute in range(1, 4):
        instance.step(START + minute * 60)
    window = page.render(store, tmp_path / "public", START + 200)["window"]
    assert (window["state"], window["day"], window["settled"]) == ("active", 1, 3)
    assert (window["success"], window["failure"], window["missing"]) == (24, 0, 0)
    assert window["availability"]["iso-v6"] == 100.0
    data = json.loads((tmp_path / "public/status.json").read_text())
    assert data["window"]["start_utc"] == "2026-11-01T16:01:00Z"
    assert "Day 1 of 14" in (tmp_path / "public/index.html").read_text()


def test_group_state_combines_member_checks():
    assert page.group_state(["success", "success"]) == "up"
    assert page.group_state(["failure", "failure"]) == "down"
    assert page.group_state(["success", "failure"]) == "degraded"
    assert page.group_state(["success", "missing"]) == "no_data"
    assert page.group_state(["failure", None]) == "down"
