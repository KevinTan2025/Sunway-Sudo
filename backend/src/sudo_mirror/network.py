"""Measured host network rates, separate from HTTP completion accounting.

Only consecutive, same-boot, explicitly selected interface counters form a
sample. Host-local baselines must be cleared when restoring another machine.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import http.client
import json
import math
from pathlib import Path
import re
import time

from .timestamps import utc

INTERVAL_SECONDS = 60
MAX_INTERVAL_SECONDS = 90
READ_LIMIT = 1024 * 1024
TIMEOUT = 3
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}")
BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
COUNTER = re.compile(r'node_network_(receive|transmit)_bytes_total\{device="([^"\\]+)"\}\s+(\S+)')
REASONS = frozenset(
    (
        "baseline_required",
        "exporter_unavailable",
        "invalid_exporter_data",
        "interface_missing",
        "interface_changed",
        "boot_changed",
        "boot_identity_unavailable",
        "counter_reset",
        "sample_gap",
        "clock_changed",
        "midnight_boundary",
        "not_configured",
    )
)


def parse_interfaces(value: str) -> tuple[str, ...]:
    if not value:
        return ()
    names = value.split(",")
    if (
        len(names) > 8
        or len(set(names)) != len(names)
        or any(not NAME.fullmatch(name) or name == "lo" for name in names)
    ):
        raise ValueError("Invalid explicit network interface selection")
    return tuple(sorted(names))


@dataclass(frozen=True)
class Sample:
    observed_at: float
    monotonic_at: float
    interfaces: tuple[str, ...]
    counters: dict[str, dict[str, int]] | None = None
    boot_time: float | None = None
    reason: str | None = None
    boot_id: str | None = None


def _read_boot_id() -> str:
    # The local kernel identity is stable across wall-clock corrections. The
    # exporter's wall-based btime is diagnostic data, not an ordered boot ID.
    with BOOT_ID_PATH.open("rb") as stream:
        value = stream.read(38)
    identity = value.decode("ascii").removesuffix("\n")
    if len(value) > 37 or not BOOT_ID.fullmatch(identity):
        raise ValueError("Invalid local boot identity")
    return identity


def _number(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or not 0 <= number <= 2**53 - 1:
        raise ValueError("Invalid network counter")
    return number


def parse_exporter(payload: bytes, interfaces: tuple[str, ...], now: float) -> tuple:
    if len(payload) > READ_LIMIT:
        raise ValueError("Exporter response exceeds bound")
    counters = {name: {} for name in interfaces}
    boot = None
    for line in payload.decode("utf-8").splitlines():
        if line.startswith("node_boot_time_seconds "):
            if boot is not None or len(line.split()) != 2:
                raise ValueError("Duplicate boot counter")
            boot = _number(line.split()[1])
            if not 0 < boot <= now:
                raise ValueError("Invalid boot counter")
        match = COUNTER.fullmatch(line)
        if match and match[2] in counters:
            direction = "rx" if match[1] == "receive" else "tx"
            value = _number(match[3])
            if not value.is_integer() or direction in counters[match[2]]:
                raise ValueError("Invalid or duplicate network counter")
            counters[match[2]][direction] = int(value)
    if boot is None:
        raise ValueError("Missing boot counter")
    if any(set(values) != {"rx", "tx"} for values in counters.values()):
        raise LookupError("Selected interface unavailable")
    return boot, counters


def _read_exporter() -> bytes:
    # HTTPConnection never reads environment proxy settings and never follows
    # redirects. This endpoint is fixed; no URL or credentials are accepted.
    connection = http.client.HTTPConnection("127.0.0.1", 9100, timeout=TIMEOUT)
    deadline = time.monotonic() + TIMEOUT
    try:
        connection.request(
            "GET", "/metrics", headers={"Accept": "text/plain", "Connection": "close"}
        )
        response = connection.getresponse()
        if (
            response.status != 200
            or response.getheader("Content-Encoding", "identity") != "identity"
        ):
            raise OSError("Exporter unavailable")
        declared = response.getheader("Content-Length")
        if declared is not None and (not declared.isdecimal() or int(declared) > READ_LIMIT):
            raise ValueError("Exporter response exceeds bound")
        parts, size = [], 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Exporter timed out")
            if connection.sock is not None:
                connection.sock.settimeout(remaining)
            chunk = response.read1(min(16384, READ_LIMIT + 1 - size))
            if not chunk:
                break
            parts.append(chunk)
            size += len(chunk)
            if size > READ_LIMIT:
                raise ValueError("Exporter response exceeds bound")
        if declared is not None and size != int(declared):
            raise ValueError("Truncated exporter response")
        return b"".join(parts)
    finally:
        connection.close()


def collect(interfaces: tuple[str, ...]) -> Sample:
    interfaces = parse_interfaces(",".join(interfaces))
    wall, monotonic = time.time(), time.monotonic()
    try:
        boot_id = _read_boot_id()
    except (OSError, ValueError):
        return Sample(
            wall,
            monotonic,
            interfaces,
            reason="boot_identity_unavailable" if interfaces else "not_configured",
        )
    if not interfaces:
        return Sample(wall, monotonic, (), reason="not_configured", boot_id=boot_id)
    try:
        payload = _read_exporter()
        end = time.monotonic()
        boot, counters = parse_exporter(payload, interfaces, wall)
        # Midpoint bounds scrape timing uncertainty to the bounded local read.
        midpoint = (end - monotonic) / 2
        return Sample(
            wall + midpoint, monotonic + midpoint, interfaces, counters, boot, boot_id=boot_id
        )
    except LookupError:
        reason = "interface_missing"
    except (ValueError, UnicodeError):
        reason = "invalid_exporter_data"
    except (OSError, http.client.HTTPException):
        reason = "exporter_unavailable"
    return Sample(wall, monotonic, interfaces, reason=reason, boot_id=boot_id)


def _day(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, timezone.utc).date().isoformat()


def _reason(connection, stamp: float, reason: str) -> None:
    day = _day(stamp)
    row = connection.execute("SELECT reasons FROM network_daily WHERE day=?", (day,)).fetchone()
    reasons = set(json.loads(row[0])) if row else set()
    reasons.add(reason)
    connection.execute(
        "INSERT INTO network_daily(day,reasons) VALUES(?,?) "
        "ON CONFLICT(day) DO UPDATE SET reasons=excluded.reasons",
        (day, json.dumps(sorted(reasons))),
    )


def record(connection, sample: Sample) -> None:
    """Write inside the caller's BEGIN IMMEDIATE transaction, never nested."""
    now = sample.observed_at
    if (
        not math.isfinite(now)
        or now < 0
        or not math.isfinite(sample.monotonic_at)
        or sample.monotonic_at < 0
    ):
        raise ValueError("Invalid sample time")
    interfaces = parse_interfaces(",".join(sample.interfaces))
    if sample.reason is not None and sample.reason not in REASONS:
        raise ValueError("Invalid sample reason")
    if sample.boot_id is not None and not BOOT_ID.fullmatch(sample.boot_id):
        raise ValueError("Invalid sample boot identity")
    try:
        current_boot = _read_boot_id()
    except (OSError, ValueError):
        current_boot = None
    if current_boot is None:
        sample = replace(
            sample,
            counters=None,
            boot_time=None,
            boot_id=None,
            reason="not_configured"
            if sample.reason == "not_configured"
            else "boot_identity_unavailable",
        )
    elif sample.boot_id is not None and sample.boot_id != current_boot:
        return  # A delayed prior-boot sample cannot replace the current boot.
    elif sample.boot_id is None:
        if sample.reason is None:
            raise ValueError("Missing sample boot identity")
        sample = replace(sample, boot_id=current_boot)
    if sample.reason is None:
        if (
            not interfaces
            or sample.boot_time is None
            or not math.isfinite(sample.boot_time)
            or not 0 < sample.boot_time <= now
            or sample.counters is None
            or set(sample.counters) != set(interfaces)
            or any(
                set(values) != {"rx", "tx"}
                or any(type(v) is not int or not 0 <= v <= 2**53 - 1 for v in values.values())
                for values in sample.counters.values()
            )
        ):
            raise ValueError("Invalid sample counters")
    prior = connection.execute("SELECT * FROM network_baseline WHERE id=1").fetchone()
    # Only the verified same-boot monotonic clock orders writers. Neither btime
    # nor wall time can order boot identities across a clock correction.
    if prior:
        if (
            sample.boot_id is not None
            and sample.boot_id == prior["boot_id"]
            and prior["monotonic_at"] is not None
            and sample.monotonic_at <= prior["monotonic_at"]
        ):
            return
        if sample.boot_id is None and now <= prior["last_attempt"]:
            return
    reason, state = sample.reason, "baseline"
    last_sample = prior["last_sample_at"] if prior else None
    if reason:
        state = "not_configured" if reason == "not_configured" else "unavailable"
    elif prior is None or prior["sampled_at"] is None or prior["boot_id"] is None:
        reason = "baseline_required"
    elif sample.boot_id != prior["boot_id"]:
        reason = "boot_changed"
    elif list(interfaces) != json.loads(prior["interfaces"]):
        reason = "interface_changed"
    else:
        elapsed = sample.monotonic_at - prior["monotonic_at"]
        wall_elapsed = now - prior["sampled_at"]
        old = json.loads(prior["counters"])
        if elapsed <= 0 or abs(wall_elapsed - elapsed) > 2:
            reason = "clock_changed"
        elif elapsed < 30:
            return  # More frequent invocations do not manufacture short peaks.
        elif elapsed > MAX_INTERVAL_SECONDS:
            reason = "sample_gap"
        elif any(
            sample.counters[name][key] < old[name][key]
            for name in interfaces
            for key in ("rx", "tx")
        ):
            reason = "counter_reset"
        elif _day(now) != _day(prior["sampled_at"]):
            # The measured interval straddles midnight; its distribution over
            # the two UTC days is unknowable, so do not apportion its bytes.
            reason = "midnight_boundary"
        else:
            rates = {
                key: sum(sample.counters[name][key] - old[name][key] for name in interfaces)
                / elapsed
                for key in ("rx", "tx")
            }
            connection.execute(
                "INSERT INTO network_daily(day,samples,covered_seconds,coverage_start,coverage_end,peak_egress,peak_ingress) "
                "VALUES(?,1,?,?,?,?,?) ON CONFLICT(day) DO UPDATE SET "
                "samples=samples+1,covered_seconds=covered_seconds+excluded.covered_seconds,"
                "coverage_start=COALESCE(coverage_start,excluded.coverage_start),coverage_end=excluded.coverage_end,"
                "peak_egress=MAX(COALESCE(peak_egress,0),excluded.peak_egress),"
                "peak_ingress=MAX(COALESCE(peak_ingress,0),excluded.peak_ingress)",
                (_day(now), elapsed, prior["sampled_at"], now, rates["tx"], rates["rx"]),
            )
            state, last_sample = "observed", now
    if reason:
        _reason(connection, now, reason)
        if prior and prior["sampled_at"] is not None and reason != "baseline_required":
            _reason(connection, prior["sampled_at"], reason)
    usable = sample.reason is None
    connection.execute(
        "INSERT INTO network_baseline(id,last_attempt,state,reason,sampled_at,monotonic_at,boot_time,interfaces,counters,last_sample_at,boot_id) "
        "VALUES(1,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
        "last_attempt=excluded.last_attempt,state=excluded.state,reason=excluded.reason,sampled_at=excluded.sampled_at,"
        "monotonic_at=excluded.monotonic_at,boot_time=excluded.boot_time,interfaces=excluded.interfaces,counters=excluded.counters,last_sample_at=excluded.last_sample_at,boot_id=excluded.boot_id",
        (
            now,
            state,
            reason,
            now if usable else None,
            sample.monotonic_at,
            sample.boot_time if usable else None,
            json.dumps(interfaces) if usable else None,
            json.dumps(sample.counters, sort_keys=True) if usable else None,
            last_sample,
            sample.boot_id,
        ),
    )


def history(connection, dates: list[str], now: float, max_age: int = 180) -> dict:
    stored = {
        row["day"]: row
        for row in connection.execute(
            "SELECT * FROM network_daily WHERE day>=? AND day<=?", (dates[0], dates[-1])
        )
    }
    days = []
    for date in dates:
        row = stored.get(date)
        start = datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp()
        # A host clock correction can leave earlier observations dated in the
        # future. They cannot be presented as already observed future days.
        if start > now:
            row = None
        samples = row["samples"] if row else 0
        reasons = json.loads(row["reasons"]) if row else []
        covered = row["covered_seconds"] if row else 0
        complete = bool(
            row
            and not reasons
            and covered >= 86400
            and row["coverage_start"] <= start
            and row["coverage_end"] >= start + 86400
        )
        state = (
            "future"
            if start > now
            else "complete"
            if complete
            else "partial"
            if samples
            else "missing"
        )
        days.append(
            {
                "date": date,
                "state": state,
                "samples": samples,
                "covered_seconds": covered,
                "reasons": reasons,
                "peak_egress_bytes_per_second": row["peak_egress"] if samples else None,
                "peak_ingress_bytes_per_second": row["peak_ingress"] if samples else None,
            }
        )
    baseline = connection.execute("SELECT * FROM network_baseline WHERE id=1").fetchone()
    state = baseline["state"] if baseline else "not_configured"
    if baseline and not 0 <= now - baseline["last_attempt"] <= max_age:
        state = "stale"
    observed = [day for day in days if day["samples"]]
    return {
        "scope": "configured_external_interfaces_all_host_protocols",
        "interval_seconds": INTERVAL_SECONDS,
        "max_interval_seconds": MAX_INTERVAL_SECONDS,
        "collector": {
            "state": state,
            "last_collected_at": utc(baseline["last_attempt"]) if baseline else None,
            "last_sample_at": utc(baseline["last_sample_at"]) if baseline else None,
            "reason": baseline["reason"] if baseline else None,
        },
        "summary": {
            **{
                f"peak_{direction}_bytes_per_second": max(
                    day[f"peak_{direction}_bytes_per_second"] for day in observed
                )
                if observed
                else None
                for direction in ("egress", "ingress")
            },
            "samples": sum(day["samples"] for day in days),
            "covered_seconds": sum(day["covered_seconds"] for day in days),
            "coverage": "complete"
            if all(day["state"] == "complete" for day in days)
            else "partial"
            if observed
            else "missing",
            "observed_days": len(observed),
            "missing_days": sum(day["state"] == "missing" for day in days),
        },
        "days": days,
        "notes": {
            "rate": "Maximum measured counter delta divided by elapsed monotonic seconds; approximately 60-second interval averages across configured external interfaces and all host protocols, not HTTPS-only or instantaneous line rate.",
            "coverage": "Only accepted consecutive samples contribute. Missing, reset and midnight-straddling intervals are not zero or apportioned between days; restored hosts require a fresh baseline.",
        },
    }
