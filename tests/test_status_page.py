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
    html = (tmp_path / "public/index.html").read_text(encoding="utf-8")
    assert "No observation has been recorded yet." in html
    assert "<script" not in html
    data = json.loads((tmp_path / "public/status.json").read_text(encoding="utf-8"))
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
    html = (tmp_path / "public/index.html").read_text(encoding="utf-8")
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
    html = (tmp_path / "public/index.html").read_text(encoding="utf-8")
    assert "11 checks: 3 successful, 0 failed, 8 missing" in html
    assert "no observation recorded ×8" in html
    assert 'class="cell missing"' in html
    assert "No checks scheduled yet" in html


def test_history_cells_explain_themselves_on_hover_and_keyboard_focus(tmp_path):
    routes = healthy_routes()
    routes[(config.ORIGIN_HOST, "HEAD", config.APT_PATH)] = lambda family: (
        Reply(reason="connection_refused")
        if family == "v6"
        else Reply(status=200, headers={"content-length": "255850"})
    )
    store = observed(tmp_path, routes)
    data = page.render(store, tmp_path / "public", START + 150)
    apt_v6 = [row for row in data["hourly"] if (row["group"], row["family"]) == ("apt", "v6")][0]
    current = apt_v6["cells"][-1]
    assert current["partial"] is True
    assert current["reasons"] == [("apt", "failure", "connection_refused", 3)]
    html = (tmp_path / "public/index.html").read_text(encoding="utf-8")
    assert "16:00–17:00 UTC · 00:00–01:00 MYT (so far)" in html
    assert "3 checks: 0 successful, 3 failed, 0 missing" in html
    assert "apt failed: connection_refused ×3" in html
    cells = re.findall(
        r'<span class="cell ([a-z -]+)" tabindex="0" role="img" aria-label="([^"]+)">', html
    )
    assert len(cells) == 6 * 24 + 6 * 7
    assert cells[0][0].endswith("edge-start") and cells[23][0].endswith("edge-end")
    assert "edge" not in cells[12][0]
    assert any("apt failed: connection_refused ×3" in label for _, label in cells)
    assert html.count('<span class="tip" aria-hidden="true">') == len(cells)
    assert " title=" not in html
    legend = html.split("class=legend", 1)[1].split("</p>", 1)[0]
    assert "tabindex" not in legend
    assert ".strip .cell:focus .tip{display:block}" in html


def test_long_reason_lists_are_shortened():
    item = {
        "expected": 120,
        "success": 100,
        "failure": 15,
        "missing": 5,
        "reasons": [
            ("readyz", "failure", "unexpected_http_status", 10),
            ("version", "failure", "request_timeout", 3),
            ("readyz", "failure", "tls_failed", 2),
            ("version", "missing", "collector_network", 1),
        ],
        "unrecorded": 4,
    }
    lines, details = page.explanation(item)
    assert lines == ["120 checks: 100 successful, 15 failed, 5 missing"]
    assert details == [
        "readyz failed: unexpected_http_status ×10",
        "version failed: request_timeout ×3",
        "readyz failed: tls_failed ×2",
        "+2 more",
    ]


def test_page_escapes_registered_text_and_includes_only_available_fonts(tmp_path):
    store = observed(tmp_path, minutes=1)
    store.add_maintenance(START + 600, START + 1200, "all", "<script>alert(1)</script>", START)
    public = tmp_path / "public"
    (public / "fonts").mkdir(parents=True)
    (public / "fonts/inter-latin-wght-normal.woff2").write_bytes(b"font")
    page.render(store, public, START + 30)
    html = (public / "index.html").read_text(encoding="utf-8")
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
    data = json.loads((tmp_path / "public/status.json").read_text(encoding="utf-8"))
    assert data["window"]["start_utc"] == "2026-11-01T16:01:00Z"
    assert "Day 1 of 14" in (tmp_path / "public/index.html").read_text(encoding="utf-8")


def test_group_state_combines_member_checks():
    assert page.group_state(["success", "success"]) == "up"
    assert page.group_state(["failure", "failure"]) == "down"
    assert page.group_state(["success", "failure"]) == "degraded"
    assert page.group_state(["success", "missing"]) == "no_data"
    assert page.group_state(["failure", None]) == "down"


def test_response_time_charts_show_medians_gaps_and_failures_without_scripts(tmp_path):
    routes = healthy_routes()
    routes[(config.ORIGIN_HOST, "HEAD", config.APT_PATH)] = lambda family: (
        Reply(reason="connection_refused", elapsed_ms=40)
        if family == "v6"
        else Reply(status=200, headers={"content-length": "255850"}, elapsed_ms=30)
    )
    store = observed(tmp_path, routes, minutes=3)
    data = page.render(store, tmp_path / "public", START + 150)
    latency = data["latency"]
    assert latency["end"] - latency["start"] == 86400 and latency["bucket"] == 300
    charts = {chart["id"]: chart["lines"] for chart in latency["charts"]}
    current = (START - latency["start"]) // 300
    assert charts["website"]["v4"]["median"][current] == 12
    assert charts["website"]["v4"]["median"][current - 1] is None
    assert charts["apt"]["v4"]["max"][current] == 30
    assert charts["apt"]["v6"]["median"][current] is None
    assert charts["apt"]["v6"]["failed"] == [current]
    assert charts["apt"]["v6"]["overall"] is None and charts["iso"]["v6"]["samples"] == 3
    html = (tmp_path / "public/index.html").read_text(encoding="utf-8")
    section = html.split("<h2 id=latency>", 1)[1].split("</section>", 1)[0]
    assert section.count("<figure class=lat-chart>") == 3
    assert section.count("<svg ") == 3 and section.count("<desc ") == 3
    assert "Median IPv4 30 ms · IPv6 no successful checks" in section
    assert "IPv6: 1 five-minute period with a failed check" in section
    assert "No successful checks recorded" not in section
    assert section.count("class=lat-fail") == 1
    assert "<script" not in html and not re.search(r"\son[a-z]+=", html)


def test_response_time_charts_are_omitted_before_any_observation(tmp_path):
    store = Store(tmp_path / "status.sqlite3")
    data = page.render(store, tmp_path / "public", START)
    assert data["latency"] is None
    assert "id=latency" not in (tmp_path / "public/index.html").read_text(encoding="utf-8")


def test_trace_breaks_lines_at_gaps_and_keeps_lone_points():
    path = page.trace([1, 2, None, 3, None, None], lambda index: index, lambda value: value)
    assert path == "M0.0,1.0 L1.0,2.0 M3.0,3.0 L3.0,3.0"
    assert page.trace([None, None], int, int) == ""
    assert [page.axis_ceiling(value) for value in (0, 84, 120, 450, 1001)] == [
        100,
        100,
        200,
        500,
        2000,
    ]
    assert page.milliseconds(84) == "84 ms" and page.milliseconds(1500) == "1.5 s"
