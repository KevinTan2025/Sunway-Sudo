"""Observed scheduler deadlines and truthful public synchronization timing."""

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import json
import math
import re
import subprocess
import time

from .database import check_schema, transaction
from .timestamps import utc

TIMERS = {
    "packages": "sudo-packages.timer",
    "iso": "sudo-iso-discovery.timer",
}
MAX_AGE = 180
MAX_TIMESTAMP = 253402300799
TIMER_PROPERTIES = (
    "LoadState",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "NextElapseUSecRealtime",
    "NextElapseUSecMonotonic",
)
SERVICE_PROPERTIES = ("LoadState", "ActiveState", "SubState")
UNITS = tuple(TIMERS.values()) + tuple(
    unit.replace(".timer", ".service") for unit in TIMERS.values()
)
QUERY_PROPERTIES = ("Id", *TIMER_PROPERTIES)
_DURATIONS = {
    "y": Decimal(31557600),
    "month": Decimal(2629800),
    "w": Decimal(604800),
    "d": Decimal(86400),
    "h": Decimal(3600),
    "min": Decimal(60),
    "s": Decimal(1),
    "ms": Decimal(".001"),
    "us": Decimal(".000001"),
}


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= MAX_TIMESTAMP


def _duration(value):
    """Parse systemd's C-locale formatted monotonic microsecond property."""
    if value in ("", "0", "infinity", "n/a"):
        return None
    if not isinstance(value, str) or len(value) > 160:
        raise ValueError("Invalid monotonic deadline")
    parts = value.split(" ")
    total, previous = Decimal(0), Decimal("Infinity")
    for part in parts:
        match = re.fullmatch(r"([0-9]{1,12}(?:\.[0-9]{1,6})?)(month|min|ms|us|y|w|d|h|s)", part)
        if not match:
            raise ValueError("Invalid monotonic deadline")
        scale = _DURATIONS[match[2]]
        if scale >= previous:
            raise ValueError("Duplicate or unordered duration unit")
        previous = scale
        total += Decimal(match[1]) * scale
    result = float(total)
    if not _finite(result):
        raise ValueError("Invalid monotonic deadline")
    return result or None


def _realtime(value):
    if value in ("", "0", "n/a", "infinity"):
        return None
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Z][a-z]{2} [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})? UTC",
        value,
    ):
        raise ValueError("Invalid realtime deadline")
    date = datetime.fromisoformat(value[4:-4]).replace(tzinfo=timezone.utc)
    if ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[date.weekday()] != value[:3]:
        raise ValueError("Invalid realtime weekday")
    return date.timestamp()


def _properties(raw):
    if not isinstance(raw, str) or len(raw) > 16384:
        raise ValueError("Invalid systemd response")
    units = {}
    for block in raw.strip().split("\n\n"):
        values = {}
        for line in block.splitlines():
            key, separator, value = line.partition("=")
            if not separator or key not in QUERY_PROPERTIES or key in values:
                raise ValueError("Invalid systemd property")
            values[key] = value
        unit = values.get("Id")
        if unit not in UNITS or unit in units:
            raise ValueError("Invalid or duplicate systemd unit")
        expected = (
            ("LoadState",)
            if values.get("LoadState") == "not-found"
            else TIMER_PROPERTIES
            if unit.endswith(".timer")
            else SERVICE_PROPERTIES
        )
        if not set(expected).issubset(values):
            raise ValueError("Incomplete systemd properties")
        units[unit] = values
    if set(units) != set(UNITS):
        raise ValueError("Incomplete systemd units")
    return units


def _timer_data(timer, service, *, before_wall, before_mono, after_wall, after_mono):
    data = {
        "schedule_state": "unavailable",
        "next_check_at": None,
        "checking": None,
        "clock_basis": None,
    }
    if timer["LoadState"] == "not-found":
        return {**data, "schedule_state": "not_configured"}
    if not (
        timer["LoadState"] == "loaded"
        and timer["ActiveState"] == "active"
        and timer["SubState"] in ("waiting", "running", "elapsed")
        and timer["UnitFileState"] in ("enabled", "enabled-runtime")
    ):
        return data
    checking = None
    if service["LoadState"] == "loaded":
        if service["ActiveState"] in ("active", "activating") and service["SubState"] in (
            "running",
            "start",
            "start-pre",
            "start-post",
        ):
            checking = True
        elif service["ActiveState"] in ("inactive", "failed") or service["SubState"] == "exited":
            checking = False
    realtime = _realtime(timer["NextElapseUSecRealtime"])
    mono = _duration(timer["NextElapseUSecMonotonic"])
    wall_mid = (before_wall + after_wall) / 2
    mono_mid = (before_mono + after_mono) / 2
    candidates = []
    if realtime is not None:
        candidates.append((realtime, "realtime"))
    if mono is not None:
        candidates.append((wall_mid + mono - mono_mid, "monotonic_mapping"))
    # A running OnUnitInactive timer has no next deadline yet. Never invent one.
    upcoming = [
        (value, basis)
        for value, basis in candidates
        if _finite(value) and after_wall < value <= after_wall + 31 * 86400
    ]
    if not upcoming and checking is not True:
        return data
    next_at, basis = min(upcoming) if upcoming else (None, None)
    return {
        "schedule_state": "observed",
        "next_check_at": next_at,
        "checking": checking,
        "clock_basis": basis,
    }


def observe_schedules(*, run=subprocess.run, wall=time.time, monotonic=time.monotonic):
    """One five-second read-only query fits within the monitor's existing time budget."""
    empty = {
        "schedule_state": "unavailable",
        "next_check_at": None,
        "checking": None,
        "clock_basis": None,
    }
    readings = {kind: dict(empty) for kind in TIMERS}
    before_wall, before_mono = wall(), monotonic()
    try:
        response = run(
            [
                "systemctl",
                "show",
                "--no-pager",
                "--property=" + ",".join(QUERY_PROPERTIES),
                "--",
                *UNITS,
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env={
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                "LC_ALL": "C",
                "TZ": "UTC",
                "SYSTEMD_COLORS": "0",
            },
        )
        if response.returncode:
            raise ValueError("Systemd observation unavailable")
        units = _properties(response.stdout)
        after_wall, after_mono = wall(), monotonic()
        if not all(_finite(value) for value in (before_wall, before_mono, after_wall, after_mono)):
            raise ValueError("Invalid observation clock")
        if (
            not 0 <= after_mono - before_mono <= 6
            or abs(after_wall - before_wall - (after_mono - before_mono)) > 1
        ):
            raise ValueError("Observation clock changed")
        for kind, unit in TIMERS.items():
            readings[kind] = _timer_data(
                units[unit],
                units[unit.replace(".timer", ".service")],
                before_wall=before_wall,
                before_mono=before_mono,
                after_wall=after_wall,
                after_mono=after_mono,
            )
        observed_at = after_wall
    except (
        OSError,
        subprocess.TimeoutExpired,
        ValueError,
        TypeError,
        InvalidOperation,
        OverflowError,
    ):
        observed_at = wall()
        readings = {kind: dict(empty) for kind in TIMERS}
    return {kind: {"observed_at": observed_at, **data} for kind, data in readings.items()}


def collect_schedules(db_path, *, observer=observe_schedules):
    readings = observer()
    with transaction(db_path) as connection:
        check_schema(connection)
        for kind, reading in readings.items():
            stamp = reading["observed_at"]
            if not _finite(stamp):
                raise ValueError("Invalid scheduler observation time")
            unit = TIMERS[kind]
            fingerprint = sha256(("sync_schedule\0" + unit).encode()).hexdigest()
            data = {key: value for key, value in reading.items() if key != "observed_at"}
            connection.execute(
                "INSERT INTO monitor_observations (fingerprint,code,subject,outcome,observed_at,provenance,data) "
                "VALUES (?, 'sync_schedule', ?, ?, ?, 'runtime', ?) ON CONFLICT(fingerprint) DO UPDATE SET "
                "outcome=excluded.outcome, observed_at=excluded.observed_at, data=excluded.data "
                "WHERE excluded.observed_at > monitor_observations.observed_at",
                (
                    fingerprint,
                    unit,
                    "healthy" if data["schedule_state"] == "observed" else "unknown",
                    stamp,
                    json.dumps(data, allow_nan=False),
                ),
            )
    return {kind: reading["schedule_state"] for kind, reading in readings.items()}


def schedule_snapshot(connection, kind, *, now):
    row = connection.execute(
        "SELECT observed_at,data FROM monitor_observations WHERE code='sync_schedule' "
        "AND subject=? AND provenance='runtime'",
        (TIMERS[kind],),
    ).fetchone()
    empty = {"schedule_state": "unavailable", "next_check_at": None, "checking": None}
    if row is None:
        return empty
    if not _finite(row["observed_at"]) or not 0 <= now - row["observed_at"] <= MAX_AGE:
        return {**empty, "schedule_state": "stale"}
    try:
        data = json.loads(row["data"])
        state = data["schedule_state"]
        if state not in ("observed", "unavailable", "not_configured"):
            raise ValueError("Invalid scheduler state")
        if state != "observed":
            return {**empty, "schedule_state": state}
        if data["checking"] is not None and type(data["checking"]) is not bool:
            raise ValueError("Invalid service observation")
        next_at = data["next_check_at"]
        if next_at is not None and (not _finite(next_at) or next_at <= row["observed_at"]):
            raise ValueError("Invalid timer deadline")
        if next_at is not None and next_at <= now:
            return {**empty, "schedule_state": "stale"}
        return {
            "schedule_state": state,
            "next_check_at": utc(next_at),
            "checking": data["checking"],
        }
    except (ValueError, TypeError, KeyError, OverflowError, AttributeError):
        return {**empty, "schedule_state": "unavailable"}


def package_timing(row, schedule, *, storage_available=True):
    return {
        "mode": "on_demand",
        "state": "unknown"
        if not storage_available
        else "checking"
        if schedule["checking"] is True
        else "not_configured"
        if row["last_check"] is None
        else "idle",
        "last_sync_at": None,
        "started_at": None,
        "next_sync_at": None,
        "next_check_at": schedule["next_check_at"],
        "schedule_state": schedule["schedule_state"],
    }


def release_timing(row, job, schedule, *, now, storage_available=True):
    state = row["state"].upper()
    result = {
        "mode": "scheduled",
        "state": "idle",
        "last_sync_at": utc(row["published_at"])
        if _finite(row["published_at"]) and row["published_at"] <= now
        else None,
        "started_at": None,
        "next_sync_at": None,
        "next_check_at": schedule["next_check_at"],
        "schedule_state": schedule["schedule_state"],
    }
    if not storage_available:
        result["state"] = "unknown"
    elif job is not None and job["state"] == "running":
        valid = (
            all(_finite(job[key]) for key in ("started_at", "heartbeat_at", "lease_expires_at"))
            and job["started_at"] <= job["heartbeat_at"] <= now < job["lease_expires_at"]
            and bool(job["lease_owner"])
            and bool(job["lease_token"])
        )
        if valid:
            result["state"] = {"VERIFYING": "verifying", "PUBLISHING": "publishing"}.get(
                state, "syncing"
            )
            result["started_at"] = utc(job["started_at"])
        else:
            result["state"] = "unknown"
    elif job is not None and job["state"] in ("queued", "retry_wait"):
        if (
            _finite(job["available_at"])
            and _finite(job["queued_at"])
            and job["queued_at"] <= now
            and job["available_at"] >= job["queued_at"]
        ):
            result["state"] = "queued" if job["state"] == "queued" else "retry_scheduled"
            result["next_sync_at"] = utc(job["available_at"])
        else:
            result["state"] = "unknown"
    elif state in (
        "SYNCING",
        "VERIFYING",
        "PUBLISHING",
        "UPDATE_PENDING",
        "RETRY_SCHEDULED",
        "DELAYED",
    ):
        result["state"] = "unknown"
    elif state == "CHECKING":
        result["state"] = "checking" if schedule["checking"] is True else "unknown"
    elif state == "FAILED":
        result["state"] = "failed"
    elif state in ("NOT_CONFIGURED", "UNKNOWN"):
        result["state"] = state.lower()
    return result
