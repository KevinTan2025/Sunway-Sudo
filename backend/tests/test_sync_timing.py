import json
import subprocess
from types import SimpleNamespace

import pytest

from sudo_mirror import sync_timing
from sudo_mirror.config import Settings
from sudo_mirror.database import connect, transaction
from sudo_mirror.monitor import Monitor
from sudo_mirror.queue import Queue
from sudo_mirror.status import build_status
from sudo_mirror.timestamps import utc


RELEASE = "ubuntu-24.04-desktop-amd64"
WALL = 1791525365.342422
MONO = 5067.772655806


def properties(**changes):
    result = {
        unit: {
            "Id": unit,
            "LoadState": "loaded",
            "ActiveState": "active" if unit.endswith(".timer") else "inactive",
            "SubState": "waiting" if unit.endswith(".timer") else "dead",
            "UnitFileState": "enabled" if unit.endswith(".timer") else "static",
        }
        for unit in sync_timing.UNITS
    }
    result["sudo-packages.timer"].update(
        NextElapseUSecRealtime="", NextElapseUSecMonotonic="1h 27min 17.301877s"
    )
    result["sudo-iso-discovery.timer"].update(
        NextElapseUSecRealtime="Fri 2026-10-09 06:00:00 UTC", NextElapseUSecMonotonic="0"
    )
    for unit, values in changes.items():
        result[unit].update(values)
    return result


def serialize(units):
    return (
        "\n\n".join(
            "\n".join(f"{key}={value}" for key, value in values.items())
            for values in units.values()
        )
        + "\n"
    )


def observe(units=None, *, wall_delta=0.02, mono_delta=0.02, raw=None, error=None):
    calls = []
    wall = iter((WALL, WALL + wall_delta, WALL + wall_delta))
    mono = iter((MONO, MONO + mono_delta))

    def run(command, **kwargs):
        calls.append((command, kwargs))
        if error is not None:
            raise error
        return SimpleNamespace(
            returncode=0, stdout=raw if raw is not None else serialize(units or properties())
        )

    result = sync_timing.observe_schedules(
        run=run, wall=lambda: next(wall), monotonic=lambda: next(mono)
    )
    return result, calls


def store(db_path, *, stamp=1000, next_at=1300, checking=False, state="observed"):
    sync_timing.collect_schedules(
        db_path,
        observer=lambda: {
            kind: {
                "observed_at": stamp,
                "next_check_at": next_at,
                "checking": checking,
                "schedule_state": state,
                "clock_basis": "realtime",
            }
            for kind in sync_timing.TIMERS
        },
    )


def release(db_path, now=1010, **settings):
    return next(
        item
        for item in build_status(Settings(db_path, **settings), now=now)["releases"]
        if item["id"] == RELEASE
    )


def test_actual_systemd_257_formatted_properties_use_one_bounded_read_only_query():
    readings, calls = observe()
    assert len(calls) == 1
    args, kwargs = calls[0]
    assert args == [
        "systemctl",
        "show",
        "--no-pager",
        "--property=" + ",".join(sync_timing.QUERY_PROPERTIES),
        "--",
        *sync_timing.UNITS,
    ]
    assert kwargs["timeout"] == 5
    assert kwargs["env"]["LC_ALL"] == "C" and kwargs["env"]["TZ"] == "UTC"
    apt = readings["packages"]
    assert apt["schedule_state"] == "observed"
    assert apt["checking"] is False
    assert apt["clock_basis"] == "monotonic_mapping"
    assert apt["next_check_at"] == pytest.approx(WALL + 5237.301877 - MONO)
    iso = readings["iso"]
    assert iso["clock_basis"] == "realtime"
    assert utc(iso["next_check_at"]) == "2026-10-09T06:00:00Z"


@pytest.mark.parametrize(
    "value,seconds",
    [
        ("1d 2h 3min 4s 5ms 6us", 93784.005006),
        ("317ms", 0.317),
        ("1us", 0.000001),
        ("0", None),
        ("infinity", None),
    ],
)
def test_monotonic_duration_units(value, seconds):
    assert sync_timing._duration(value) == (pytest.approx(seconds) if seconds is not None else None)


@pytest.mark.parametrize(
    "value", ["-1s", "1s 1h", "1s 2s", "1hour", "1.0000001s", "1s secret", "NaNs"]
)
def test_invalid_monotonic_deadlines_are_not_guessed(value):
    with pytest.raises(ValueError):
        sync_timing._duration(value)


@pytest.mark.parametrize(
    "value",
    ["Thu 2026-10-09 06:00:00 UTC", "Fri 2026-10-09 06:00:00 +0800", "Fri 2026-99-09 06:00:00 UTC"],
)
def test_realtime_requires_correct_calendar_and_explicit_utc(value):
    with pytest.raises(ValueError):
        sync_timing._realtime(value)


@pytest.mark.parametrize(
    "changes",
    [
        {"ActiveState": "inactive"},
        {"UnitFileState": "disabled"},
        {"UnitFileState": "masked"},
        {"SubState": "failed"},
    ],
)
def test_disabled_or_stopped_timer_does_not_advertise_old_deadline(changes):
    readings, _ = observe(properties(**{"sudo-packages.timer": changes}))
    assert readings["packages"]["schedule_state"] == "unavailable"
    assert readings["packages"]["next_check_at"] is None
    assert readings["iso"]["schedule_state"] == "observed"


def test_missing_timer_is_not_configured():
    units = properties()
    units["sudo-packages.timer"] = {"Id": "sudo-packages.timer", "LoadState": "not-found"}
    readings, _ = observe(units)
    assert readings["packages"]["schedule_state"] == "not_configured"


def test_running_check_without_next_timer_deadline_does_not_invent_interval():
    units = properties(
        **{
            "sudo-packages.timer": {"NextElapseUSecMonotonic": "0"},
            "sudo-packages.service": {"ActiveState": "activating", "SubState": "start"},
        }
    )
    readings, _ = observe(units)
    assert readings["packages"] == {
        "observed_at": WALL + 0.02,
        "schedule_state": "observed",
        "next_check_at": None,
        "checking": True,
        "clock_basis": None,
    }
    units["sudo-packages.service"].update(ActiveState="inactive", SubState="dead")
    assert observe(units)[0]["packages"]["schedule_state"] == "unavailable"


@pytest.mark.parametrize("wall_delta,mono_delta", [(10, 0.02), (-2, 0.02), (7, 7), (0.02, -1)])
def test_clock_jump_or_observation_overrun_invalidates_schedule(wall_delta, mono_delta):
    readings, _ = observe(wall_delta=wall_delta, mono_delta=mono_delta)
    assert {item["schedule_state"] for item in readings.values()} == {"unavailable"}
    assert all(item["next_check_at"] is None for item in readings.values())


@pytest.mark.parametrize(
    "mutate",
    [
        lambda raw: raw.replace("Id=sudo-packages.timer", "Id=untrusted.timer"),
        lambda raw: raw + "\n" + raw,
        lambda raw: raw.replace("LoadState=loaded\n", "", 1),
        lambda raw: raw.replace(
            "Id=sudo-packages.timer", "Id=sudo-packages.timer\nId=sudo-packages.timer"
        ),
        lambda raw: raw + "X" * 16385,
    ],
)
def test_batch_parser_requires_exact_fixed_unit_identity_and_properties(mutate):
    readings, _ = observe(raw=mutate(serialize(properties())))
    assert {item["schedule_state"] for item in readings.values()} == {"unavailable"}


def test_query_timeout_exports_no_command_output_or_exception_text():
    readings, calls = observe(
        error=subprocess.TimeoutExpired(
            "private-command", 5, output="private-stdout", stderr="private-stderr"
        )
    )
    assert len(calls) == 1
    assert "private" not in json.dumps(readings)
    assert {item["schedule_state"] for item in readings.values()} == {"unavailable"}


def test_scheduler_collection_preserves_schema_and_does_not_raise_alerts(db_path):
    store(db_path)
    store(db_path, stamp=999, next_at=None, state="unavailable")
    with connect(db_path, readonly=True) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 5
        assert connection.execute("SELECT COUNT(*) FROM monitor_observations").fetchone()[0] == 2
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
        snapshot = sync_timing.schedule_snapshot(connection, "packages", now=1010)
    assert snapshot == {"schedule_state": "observed", "next_check_at": utc(1300), "checking": False}


@pytest.mark.parametrize(
    "stamp,next_at,now", [(1000, 1500, 1181), (1100, 1500, 1000), (1000, 1010, 1010)]
)
def test_stale_future_or_already_elapsed_observation_hides_deadline_and_activity(
    db_path, stamp, next_at, now
):
    store(db_path, stamp=stamp, next_at=next_at, checking=True)
    with connect(db_path, readonly=True) as connection:
        snapshot = sync_timing.schedule_snapshot(connection, "packages", now=now)
    assert snapshot == {"schedule_state": "stale", "next_check_at": None, "checking": None}


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        {"schedule_state": "observed"},
        {"schedule_state": "observed", "checking": 1, "next_check_at": 1300},
        {"schedule_state": "observed", "checking": False, "next_check_at": True},
    ],
)
def test_invalid_persisted_payload_fails_closed(db_path, payload):
    store(db_path)
    with transaction(db_path) as connection:
        connection.execute("UPDATE monitor_observations SET data=?", (json.dumps(payload),))
    with connect(db_path, readonly=True) as connection:
        assert (
            sync_timing.schedule_snapshot(connection, "iso", now=1010)["schedule_state"]
            == "unavailable"
        )


def test_apt_metadata_checks_never_claim_repository_sync(db_path):
    with transaction(db_path) as connection:
        connection.execute("UPDATE packages SET last_check=990,health='available'")
    store(db_path, checking=True)
    result = build_status(Settings(db_path), now=1010)
    assert len(result["packages"]) == 6 and len(result["releases"]) == 9
    for package in result["packages"]:
        assert package["last_check"] == utc(990)
        assert package["sync"] == {
            "mode": "on_demand",
            "state": "checking",
            "last_sync_at": None,
            "started_at": None,
            "next_sync_at": None,
            "next_check_at": utc(1300),
            "schedule_state": "observed",
        }


def test_unconfigured_catalog_does_not_fabricate_schedule(db_path):
    body = build_status(Settings(db_path), now=1010)
    for item in body["packages"] + body["releases"]:
        assert item["sync"]["state"] == "not_configured"
        assert item["sync"]["schedule_state"] == "unavailable"
        assert item["sync"]["next_sync_at"] is None
        assert item["sync"]["next_check_at"] is None


def test_real_queue_claim_heartbeat_and_expiry_control_activity(db_path):
    store(db_path)
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1001)
    queued = release(db_path)["sync"]
    assert queued["state"] == "queued" and queued["next_sync_at"] == utc(1001)
    assert queued["started_at"] is None
    job = queue.claim("private-worker", lease_seconds=30, now=1002)
    active = release(db_path)["sync"]
    assert active["state"] == "syncing" and active["started_at"] == utc(1002)
    assert active["next_sync_at"] is None
    assert release(db_path, now=1032)["sync"]["state"] == "unknown"
    assert "private-worker" not in json.dumps(release(db_path))
    queue.heartbeat(job["id"], job["lease_token"], lease_seconds=30, now=1031)
    assert release(db_path, now=1032)["sync"]["state"] == "syncing"


@pytest.mark.parametrize(
    "phase,expected", [("VERIFYING", "verifying"), ("PUBLISHING", "publishing")]
)
def test_transfer_phase_requires_real_live_lease(db_path, phase, expected):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1001)
    queue.claim("worker", lease_seconds=30, now=1002)
    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE releases SET state=?,published_at=900 WHERE id=?", (phase, RELEASE)
        )
    assert release(db_path)["sync"]["state"] == expected
    stale = release(db_path, now=1032)["sync"]
    assert stale["state"] == "unknown" and stale["started_at"] is None
    assert stale["last_sync_at"] == utc(900)


def test_retry_eligibility_is_persisted_due_time_not_discovery_deadline(db_path):
    store(db_path)
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1001)
    job = queue.claim("worker", now=1002)
    queue.fail(job["id"], job["lease_token"], "private-error", now=1003)
    timing = release(db_path)["sync"]
    assert timing["state"] == "retry_scheduled"
    assert timing["next_sync_at"] == utc(1303)
    assert timing["next_check_at"] == utc(1300)
    assert "private-error" not in json.dumps(release(db_path))


def test_queue_due_time_before_enqueue_cannot_be_advertised(db_path):
    Queue(db_path).enqueue(RELEASE, "a" * 64, provenance="fixture", now=1001)
    with transaction(db_path) as connection:
        connection.execute("UPDATE jobs SET available_at=900")
    timing = release(db_path)["sync"]
    assert timing["state"] == "unknown" and timing["next_sync_at"] is None


def test_iso_checking_needs_fresh_observed_metadata_service(db_path):
    with transaction(db_path) as connection:
        connection.execute("UPDATE releases SET state='CHECKING' WHERE id=?", (RELEASE,))
    assert release(db_path)["sync"]["state"] == "unknown"
    store(db_path, checking=True)
    assert release(db_path)["sync"]["state"] == "checking"
    assert release(db_path, now=1181)["sync"]["state"] == "unknown"


def test_old_release_state_without_live_job_cannot_look_current(db_path):
    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE releases SET state='SYNCING',published_at=900,started_at=901 WHERE id=?",
            (RELEASE,),
        )
    item = release(db_path)
    assert item["state"] == "SYNCING"
    assert item["sync"]["state"] == "unknown" and item["sync"]["started_at"] is None
    assert item["sync"]["last_sync_at"] == utc(900)


@pytest.mark.parametrize(
    "state,expected",
    [
        ("NOT_CONFIGURED", "not_configured"),
        ("not_configured", "not_configured"),
        ("UNKNOWN", "unknown"),
        ("unknown", "unknown"),
        ("DELAYED", "unknown"),
    ],
)
def test_unconfigured_unknown_or_delayed_without_job_never_claims_idle(db_path, state, expected):
    with transaction(db_path) as connection:
        connection.execute("UPDATE releases SET state=? WHERE id=?", (state, RELEASE))
    assert release(db_path)["sync"]["state"] == expected


def test_unconfirmed_storage_hides_real_job_activity(db_path):
    queue = Queue(db_path)
    queue.enqueue(RELEASE, "a" * 64, provenance="fixture", now=1001)
    queue.claim("worker", now=1002)
    assert release(db_path, iso_storage_required=True)["sync"]["state"] == "unknown"


def test_monitor_runtime_collection_is_opt_in_and_uses_single_batch_observer(db_path, monkeypatch):
    calls = []

    def collect(path):
        calls.append(path)
        return {"packages": "observed", "iso": "unavailable"}

    monkeypatch.setattr(sync_timing, "collect_schedules", collect)
    assert "sync-schedules" not in Monitor(db_path).collect_once()["collected"]
    result = Monitor(db_path).collect_once(observe_schedules=True)
    assert calls == [db_path]
    assert result["collected"]["sync-schedules"] == {"packages": "observed", "iso": "unavailable"}
