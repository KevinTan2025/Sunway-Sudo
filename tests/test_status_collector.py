from status_support import (
    COMMIT,
    ISO_A,
    ISO_B,
    ISO_SIZE,
    START,
    FakeClock,
    FakeRequester,
    healthy_routes,
    json_reply,
)

import sqlite3
from threading import Event

import pytest
from sudo_status import config
from sudo_status.collector import Collector, next_slot, slot_of
from sudo_status.probe import Reply
from sudo_status.store import Store


def collector(tmp_path, requester=None, clock=None, **options):
    store = Store(tmp_path / "status.sqlite3")
    clock = clock or FakeClock(START)
    instance = Collector(
        store,
        requester or FakeRequester(),
        clock=clock,
        clock_state=options.pop("clock_state", lambda: True),
        **options,
    )
    store.start_run(instance.run_id, int(clock()), "test", config.protocol_hash(), "test-host")
    return store, instance


def rows(store, slot):
    return {key[1]: value for key, value in store.samples(slot, slot + 60).items()}


def test_slots_are_aligned_to_utc_minute_boundaries():
    assert START % 60 == 0
    assert slot_of(START + 59.9) == START
    assert next_slot(START) == START
    assert next_slot(START + 0.001) == START + 60


def test_healthy_slot_records_every_series_and_both_control_checks(tmp_path):
    store, instance = collector(tmp_path)
    assert instance.step(START + 0.25) == START
    samples = rows(store, START)
    assert set(samples) == set(config.SERIES)
    assert all(item["outcome"] == "success" for item in samples.values())
    assert samples["readyz-v4"]["start_offset_ms"] == 250
    assert samples["version-v6"]["version"] == "v0.3.0-prod.5"
    assert samples["version-v6"]["commit_sha"] == COMMIT
    assert samples["iso-v4"]["target_path"] == ISO_A
    assert samples["apt-v4"]["target_path"] == config.APT_PATH
    assert samples["readyz-v4"]["clock_synchronized"] == 1
    controls = store.controls(START, START + 60)
    assert [(item["family"], item["outcome"]) for item in controls] == [("v4", "ok"), ("v6", "ok")]
    assert store.runs()[0]["first_slot"] == store.runs()[0]["last_slot"] == START


def test_failure_needs_a_working_control_check_otherwise_the_sample_is_missing(tmp_path):
    routes = healthy_routes()
    routes[(config.ORIGIN_HOST, "GET", "/readyz")] = lambda family: Reply(
        reason="connection_refused", address="192.0.2.43"
    )
    for host in config.CONTROL_HOSTS:
        healthy = routes[(host, "HEAD", "/")]
        routes[(host, "HEAD", "/")] = lambda family, healthy=healthy: (
            Reply(reason="network_unreachable") if family == "v6" else healthy(family)
        )
    store, instance = collector(tmp_path, FakeRequester(routes))
    instance.step(START)
    samples = rows(store, START)
    assert (samples["readyz-v4"]["outcome"], samples["readyz-v4"]["reason"]) == (
        "failure",
        "connection_refused",
    )
    assert (samples["readyz-v6"]["outcome"], samples["readyz-v6"]["reason"]) == (
        "missing",
        "collector_network",
    )
    assert samples["readyz-v6"]["detail"] == "connection_refused"
    assert samples["version-v6"]["outcome"] == "success"
    v6 = [item for item in store.controls(START, START + 60) if item["family"] == "v6"][0]
    assert (v6["outcome"], v6["reason"]) == ("failed", "network_unreachable")


def test_late_start_and_skipped_slots_are_missing_and_never_probed(tmp_path):
    requester = FakeRequester()
    store, instance = collector(tmp_path, requester)
    instance.step(START)
    calls = len(requester.calls)
    instance.step(START + 180 + 31)
    assert len(requester.calls) == calls
    for slot in (START + 60, START + 120, START + 180):
        assert {item["outcome"] for item in rows(store, slot).values()} == {"missing"}
        assert {item["reason"] for item in rows(store, slot).values()} == {"collector_late"}
    assert store.runs()[0]["last_slot"] == START + 180


def test_clock_moving_backwards_never_rewrites_a_slot(tmp_path):
    store, instance = collector(tmp_path)
    instance.step(START + 65)
    assert instance.step(START + 10) is None
    assert len(store.samples(START, START + 120)) == len(config.SERIES)


def test_second_writer_for_the_same_slot_is_rejected(tmp_path):
    store, first = collector(tmp_path)
    first.step(START)
    second = Collector(store, FakeRequester(), clock=FakeClock(START), clock_state=lambda: True)
    store.start_run(second.run_id, START, "test", config.protocol_hash(), "other-host")
    with pytest.raises(sqlite3.IntegrityError):
        second.step(START + 5)


def test_observations_are_append_only(tmp_path):
    store, instance = collector(tmp_path)
    instance.step(START)
    with pytest.raises(sqlite3.IntegrityError, match="append_only"):
        store.db.execute("UPDATE samples SET outcome = 'success' WHERE series = 'iso-v4'")
    with pytest.raises(sqlite3.IntegrityError, match="append_only"):
        store.db.execute("DELETE FROM samples")
    with pytest.raises(sqlite3.IntegrityError, match="append_only"):
        store.db.execute("DELETE FROM controls")


def test_iso_location_follows_publication_and_404_forces_a_refresh(tmp_path):
    routes = healthy_routes()
    requester = FakeRequester(routes)
    store, instance = collector(tmp_path, requester)
    instance.step(START)
    assert rows(store, START)["iso-v4"]["outcome"] == "success"
    # A new revision is published and the previous one is pruned before the hourly refresh.
    routes.update(healthy_routes(ISO_B))
    del routes[(config.ORIGIN_HOST, "HEAD", ISO_A)]
    instance.step(START + 60)
    stale = rows(store, START + 60)["iso-v4"]
    assert (stale["outcome"], stale["http_status"], stale["target_path"]) == ("failure", 404, ISO_A)
    # Both families used the same location within the slot, whatever the thread timing.
    assert rows(store, START + 60)["iso-v6"]["target_path"] == ISO_A
    instance.step(START + 120)
    current = rows(store, START + 120)
    assert current["iso-v4"]["outcome"] == current["iso-v6"]["outcome"] == "success"
    assert current["iso-v4"]["target_path"] == ISO_B
    assert [event["detail"] for event in store.events("iso_location")] == [
        f"{ISO_A} {ISO_SIZE}",
        f"{ISO_B} {ISO_SIZE}",
    ]
    status_reads = [call for call in requester.calls if call[2] == "/api/v1/status"]
    assert len(status_reads) == 2


def test_iso_location_is_refreshed_on_its_interval_and_kept_when_the_api_fails(tmp_path):
    routes = healthy_routes()
    requester = FakeRequester(routes)
    store, instance = collector(tmp_path, requester)
    instance.step(START)
    routes[(config.ORIGIN_HOST, "GET", "/api/v1/status")] = lambda family: json_reply(
        {}, status=503
    )
    later = START + config.ISO_REFRESH_SECONDS
    instance.step(later)
    assert rows(store, later)["iso-v4"]["outcome"] == "success"
    assert rows(store, later)["iso-v4"]["target_path"] == ISO_A
    status_reads = [call for call in requester.calls if call[2] == "/api/v1/status"]
    assert [call[3] for call in status_reads] == ["v4", "v4", "v6"]


def test_unresolved_iso_location_is_a_failure_of_the_public_api(tmp_path):
    routes = healthy_routes()
    routes[(config.ORIGIN_HOST, "GET", "/api/v1/status")] = lambda family: json_reply(
        {}, status=503
    )
    store, instance = collector(tmp_path, FakeRequester(routes))
    instance.step(START)
    sample = rows(store, START)["iso-v4"]
    assert (sample["outcome"], sample["reason"], sample["http_status"]) == (
        "failure",
        "iso_url_unresolved",
        None,
    )


def test_unexpected_collector_error_is_recorded_as_missing(tmp_path):
    class Broken(FakeRequester):
        def request(self, *arguments, **options):
            raise RuntimeError("bug")

    store, instance = collector(tmp_path, Broken())
    instance.step(START)
    assert {item["reason"] for item in rows(store, START).values()} == {"collector_error"}
    assert store.events("observation_failed")[0]["detail"] == "RuntimeError"


def test_page_or_notification_errors_never_lose_the_slot(tmp_path):
    def broken(slot, samples):
        raise OSError("disk")

    store, instance = collector(tmp_path, after_slot=broken)
    instance.step(START)
    assert len(rows(store, START)) == len(config.SERIES)
    assert store.events("after_slot_failed")[0]["detail"] == "OSError"


def test_clock_state_is_checked_periodically_and_changes_are_logged(tmp_path):
    states = iter([True, False, False])
    store, instance = collector(tmp_path, clock_state=lambda: next(states))
    instance.step(START)
    instance.step(START + 60)
    instance.step(START + config.CLOCK_CHECK_SECONDS)
    instance.step(START + config.CLOCK_CHECK_SECONDS + 60)
    assert [event["kind"] for event in store.events() if event["kind"].startswith("clock_")] == [
        "clock_synchronized",
        "clock_unsynchronized",
    ]
    assert rows(store, START + 60)["apt-v4"]["clock_synchronized"] == 1
    assert rows(store, START + config.CLOCK_CHECK_SECONDS)["apt-v4"]["clock_synchronized"] == 0


def test_run_waits_for_boundaries_and_restart_never_backfills(tmp_path):
    clock = FakeClock(START - 20.5)
    store = Store(tmp_path / "status.sqlite3")
    stop = Event()
    seen = []

    def after(slot, samples):
        seen.append(slot)
        if len(seen) == 3:
            stop.set()

    first = Collector(
        store, FakeRequester(), clock=clock, clock_state=lambda: True, after_slot=after
    )
    first.run(stop, wait=clock.wait)
    assert seen == [START, START + 60, START + 120]
    assert store.events("collector_started")[0]["run_id"] == first.run_id
    assert store.events("collector_stopped")[0]["run_id"] == first.run_id

    clock.now = START + 600 + 42
    stop.clear()
    seen.clear()
    second = Collector(
        store, FakeRequester(), clock=clock, clock_state=lambda: True, after_slot=after
    )
    second.run(stop, wait=clock.wait)
    assert seen == [START + 660, START + 720, START + 780]
    assert store.samples(START + 180, START + 660) == {}
    runs = store.runs()
    assert [(run["first_slot"], run["last_slot"]) for run in runs] == [
        (START, START + 120),
        (START + 660, START + 780),
    ]


def test_slow_requests_cannot_extend_past_the_request_budget(tmp_path):
    routes = healthy_routes()
    routes[(config.ORIGIN_HOST, "HEAD", config.APT_PATH)] = lambda family: Reply(
        reason="request_timeout", status=200, headers={"content-length": "255850"}
    )
    store, instance = collector(tmp_path, FakeRequester(routes))
    instance.step(START)
    assert rows(store, START)["apt-v4"]["reason"] == "request_timeout"
    assert rows(store, START)["apt-v4"]["outcome"] == "failure"
