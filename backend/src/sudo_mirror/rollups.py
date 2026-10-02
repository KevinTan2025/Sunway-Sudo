"""Transactional anonymous log cursors and bounded UTC daily history.

Only normal rename rotation is replayed. Ambiguous resets lose coverage rather
than inventing counts or re-reading potentially already counted records.
"""

import calendar
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat

from .database import check_schema, transaction
from .timestamps import timestamp, utc
from .network import Sample, history as network_history, record as record_network

SOURCES = ("nginx-apt", "nginx-iso", "acng")
COUNTERS = (
    "requests",
    "download_bytes",
    "http_4xx",
    "http_5xx",
    "incoming_records",
    "outgoing_records",
    "upstream_bytes",
    "served_bytes",
    "error_bytes",
)
PUBLIC_COUNTERS = COUNTERS[:4]
READ_LIMIT = 512 * 1024  # per source, at most 1.5 MiB per invocation
ANCHOR = 256
PEAK_WINDOW = 300


def _day(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, timezone.utc).date().isoformat()


def _start(day: str) -> float:
    return datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp()


def _zero() -> dict:
    return dict.fromkeys(COUNTERS, 0)


def _daily(
    connection, source, day, *, observed=False, start=None, end=None, reason=None, increments=None
):
    row = connection.execute(
        "SELECT * FROM metric_daily WHERE day=? AND source=?", (day, source)
    ).fetchone()
    counters = json.loads(row["counters"]) if row else _zero()
    reasons = set(json.loads(row["reasons"])) if row else set()
    if reason:
        reasons.add(reason)
    for key, value in (increments or {}).items():
        counters[key] += value
        if counters[key] > 2**63 - 1:
            raise ValueError("Metric counter limit exceeded")
    begin = row["coverage_start"] if row else None
    finish = row["coverage_end"] if row else None
    if start is not None:
        begin = start if begin is None else min(begin, start)
    if end is not None:
        finish = end if finish is None else max(finish, end)
    connection.execute(
        "INSERT INTO metric_daily(day,source,observed,coverage_start,coverage_end,counters,reasons) VALUES(?,?,?,?,?,?,?) "
        "ON CONFLICT(day,source) DO UPDATE SET observed=excluded.observed,coverage_start=excluded.coverage_start,"
        "coverage_end=excluded.coverage_end,counters=excluded.counters,reasons=excluded.reasons",
        (
            day,
            source,
            int(observed or row is not None and row["observed"]),
            begin,
            finish,
            json.dumps(counters, sort_keys=True),
            json.dumps(sorted(reasons)),
        ),
    )


def _cover(connection, source, begin, end, reason=None):
    # A very long missed period cannot create unbounded work or claim coverage.
    if end - begin > 31 * 86400:
        begin, reason = end, "collection_gap"
    day = _day(begin)
    while _start(day) <= end:
        start = _start(day)
        _daily(
            connection,
            source,
            day,
            observed=True,
            start=max(start, begin),
            end=min(start + 86400, end),
            reason=reason,
        )
        day = _day(start + 86400)


def _parse(source: str, line: bytes, now: float):
    text = line.decode("ascii")
    values = _zero()
    if source == "acng":
        match = re.fullmatch(r"(\d+)\|([IOE])\|(\d+)\r?\n", text)
        if not match:
            raise ValueError("Invalid anonymous cache record")
        when, direction, amount = int(match[1]), match[2], int(match[3])
        if direction == "I":
            values.update(incoming_records=1, upstream_bytes=amount)
        elif direction == "O":
            values.update(outgoing_records=1, served_bytes=amount)
        else:
            values["error_bytes"] = amount
    else:
        fields = text.split()
        if len(fields) != 5:
            raise ValueError("Invalid anonymous download record")
        date, method, code, count, duration = fields
        dt = datetime.fromisoformat(date.replace("Z", "+00:00"))
        when, status, amount, seconds = dt.timestamp(), int(code), int(count), float(duration)
        if (
            dt.tzinfo is None
            or not re.fullmatch(r"[A-Z]{1,20}", method)
            or not 100 <= status <= 599
            or not math.isfinite(seconds)
            or seconds < 0
        ):
            raise ValueError("Invalid download measurement")
        values.update(
            requests=1, http_4xx=int(400 <= status < 500), http_5xx=int(500 <= status < 600)
        )
        if method == "GET" and status in (200, 206):
            values["download_bytes"] = amount
    if not 0 <= amount <= 2**53 - 1 or when < 0:
        raise ValueError("Record outside collection bounds")
    return when, values


def _open(path: Path):
    if not path.is_absolute() or path.resolve() != path:
        raise OSError("Unsafe metric source")
    descriptor = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise OSError("Metric source must be a direct regular file")
        return os.fdopen(descriptor, "rb"), metadata
    except BaseException:
        os.close(descriptor)
        raise


def _anchor(stream, offset):
    length = min(offset, ANCHOR)
    stream.seek(0)
    head = stream.read(length)
    stream.seek(max(0, offset - ANCHOR))
    tail = stream.read(length)
    if len(head) != length or len(tail) != length:
        raise OSError("Metric source changed during read")
    return {"head": hashlib.sha256(head).hexdigest(), "tail": hashlib.sha256(tail).hexdigest()}


def _source(connection, name, path, now, recovery):
    old_row = connection.execute("SELECT * FROM metric_cursors WHERE source=?", (name,)).fetchone()
    old = json.loads(old_row["state"]) if old_row else None
    # A failing source retains its recovery baseline until it can be opened;
    # successfully baselined sources must not repeatedly discard new records.
    recovery = recovery and old is None
    old_streams = {item["identity"]: item for item in old["streams"]} if old else {}
    handles, reasons, entries, peaks = [], set(), [], {}
    try:
        for candidate in (Path(str(path) + ".1"), path):
            try:
                stream, metadata = _open(candidate)
            except FileNotFoundError:
                if candidate == path:
                    raise
                continue
            identity = f"{metadata.st_dev}:{metadata.st_ino}"
            if any(item[2] == identity for item in handles):
                stream.close()
                raise OSError("Duplicate log source identity")
            handles.append((stream, metadata, identity, candidate == path))
        active = next(item[2] for item in handles if item[3])
        identities = {item[2] for item in handles}
        gap = bool(old and old["active"] not in identities)
        if old and old.get("gap_since") is not None:
            reasons.add("collection_gap")
        if recovery:
            reasons.add("recovery_gap")
        elif not old:
            reasons.add("initial_partial")
        if gap:
            reasons.add("rotation_gap")
            if Path(str(path) + ".1.gz").exists():
                reasons.add("compressed_rotation_gap")
        # A removed retired file's inode may be reused immediately by logrotate.
        # Establish the rename chain independently: the prior active file must
        # now be .1, still containing the exact bytes at its committed cursor.
        rotated_active = next(
            (item for item in handles if old and item[2] == old["active"] and not item[3]), None
        )
        rotated_prior = old_streams.get(old["active"]) if old else None
        continuous_rotation = bool(
            rotated_active
            and rotated_prior
            and rotated_active[1].st_size >= rotated_prior["offset"]
            and _anchor(rotated_active[0], rotated_prior["offset"]) == rotated_prior["anchor"]
        )
        budget, caught_up = READ_LIMIT, True
        for stream, metadata, identity, is_current in handles:
            prior = old_streams.get(identity)
            offset = prior["offset"] if prior else 0
            reset = bool(
                prior and (offset > metadata.st_size or _anchor(stream, offset) != prior["anchor"])
            )
            if (
                is_current
                and prior
                and old
                and identity != old["active"]
                and continuous_rotation
                and reset
            ):
                # A distinct new active file, with a verified predecessor and
                # different bytes, is a new generation despite retired-inode
                # reuse. If old bytes still match, retain the retired cursor to
                # avoid replaying a file that was moved back into place.
                prior, offset, reset = None, 0, False
            if reset:
                reasons.add("stream_reset")
            unknown_retired = bool(old and not prior and not is_current)
            if unknown_retired:
                reasons.add("rotation_gap")
            if recovery or gap or reset or unknown_retired:
                offset = metadata.st_size  # ambiguous bytes must not be replayed
            stream.seek(offset)
            while offset < metadata.st_size and budget > 0:
                remaining = min(16385, metadata.st_size - offset, budget)
                line = stream.readline(remaining)
                if not line:
                    break
                if not line.endswith(b"\n"):
                    if len(line) >= 16385:
                        reasons.add("invalid_record")
                        offset = metadata.st_size
                    else:
                        caught_up = False
                        reasons.add(
                            "pending_record"
                            if metadata.st_size - offset <= budget
                            else "read_limit"
                        )
                    break
                offset += len(line)
                budget -= len(line)
                try:
                    when, values = _parse(name, line, now)
                except (ValueError, OverflowError, UnicodeError):
                    reasons.add("invalid_record")
                    continue
                if when > now:
                    # The active writer can append after the snapshot clock was
                    # sampled. Keep the complete record for the next invocation.
                    offset -= len(line)
                    caught_up = False
                    reasons.add("pending_record")
                    break
                if when < now - 31 * 86400:
                    reasons.add("outside_retention")
                    continue
                _daily(
                    connection,
                    name,
                    _day(when),
                    observed=True,
                    increments=values,
                    reason="initial_partial" if not old else "recovery_gap" if recovery else None,
                )
                if name != "acng" and values["download_bytes"]:
                    second = int(when)
                    peaks[second] = peaks.get(second, 0) + values["download_bytes"]
            current = os.fstat(stream.fileno())
            if current.st_size < offset:
                raise OSError("Metric source truncated during read")
            if offset < current.st_size:
                caught_up = False
                if budget <= 0:
                    reasons.add("read_limit")
            entries.append(
                {"identity": identity, "offset": offset, "anchor": _anchor(stream, offset)}
            )
        if old and not reasons and caught_up:
            _cover(connection, name, old_row["observed_at"], now)
        else:
            _cover(connection, name, now, now)
        for reason in reasons:
            _daily(connection, name, _day(now), reason=reason)
        if old and old.get("gap_since") is not None:
            _cover(connection, name, old["gap_since"], now, "collection_gap")
        if old and reasons & {"rotation_gap", "stream_reset", "invalid_record"}:
            _cover(connection, name, old_row["observed_at"], now, "collection_gap")
        if name != "acng" and reasons & {
            "rotation_gap",
            "stream_reset",
            "invalid_record",
            "recovery_gap",
            "collection_gap",
        }:
            connection.execute(
                "UPDATE metric_daily SET peak_complete=0 WHERE source=? AND day>=? AND day<=?",
                (name, _day(old_row["observed_at"] if old_row else now), _day(now)),
            )
        connection.execute(
            "INSERT INTO metric_cursors(source,observed_at,state) VALUES(?,?,?) "
            "ON CONFLICT(source) DO UPDATE SET observed_at=excluded.observed_at,state=excluded.state",
            (name, now, json.dumps({"active": active, "streams": entries}, sort_keys=True)),
        )
        return peaks
    finally:
        for stream, *_ in handles:
            stream.close()


def save_with_rollups(
    db_path: Path, snapshot: dict, sources: dict[str, Path], *, network_sample: Sample | None = None
) -> None:
    if set(sources) != set(SOURCES) or len(set(map(str, sources.values()))) != 3:
        raise ValueError("Rollups require the three distinct managed log sources")
    now = timestamp(snapshot["generated_at"])
    with transaction(db_path) as connection:
        check_schema(connection)
        if network_sample is not None:
            record_network(connection, network_sample)
        state = connection.execute("SELECT * FROM metric_rollup_state WHERE id=1").fetchone()
        if state and state["last_collected"] is not None and now <= state["last_collected"]:
            return
        peaks = {}
        for name in SOURCES:
            # One unavailable file cannot roll back another source's good facts.
            connection.execute("SAVEPOINT source_read")
            try:
                values = _source(
                    connection,
                    name,
                    Path(sources[name]),
                    now,
                    bool(state and state["recovery_pending"]),
                )
                connection.execute("RELEASE source_read")
                for second, amount in values.items():
                    peaks[second] = peaks.get(second, 0) + amount
            except (OSError, ValueError, OverflowError):
                connection.execute("ROLLBACK TO source_read")
                connection.execute("RELEASE source_read")
                _daily(connection, name, _day(now), reason="source_unavailable")
                previous_cursor = connection.execute(
                    "SELECT observed_at,state FROM metric_cursors WHERE source=?", (name,)
                ).fetchone()
                if previous_cursor:
                    cursor_state = json.loads(previous_cursor["state"])
                    cursor_state.setdefault("gap_since", previous_cursor["observed_at"])
                    connection.execute(
                        "UPDATE metric_cursors SET state=? WHERE source=?",
                        (json.dumps(cursor_state, sort_keys=True), name),
                    )
                if name != "acng":
                    connection.execute(
                        "UPDATE metric_daily SET peak_complete=0 WHERE source=? AND day=?",
                        (name, _day(now)),
                    )
        sealed = state["sealed_before"] if state else None
        late_days = set()
        for second, amount in peaks.items():
            if sealed is not None and second <= sealed:
                connection.execute(
                    "UPDATE metric_daily SET peak_complete=0 WHERE day=? AND source IN ('nginx-apt','nginx-iso')",
                    (_day(second),),
                )
                late_days.add(_day(second))
                continue
            previous = connection.execute(
                "SELECT bytes FROM metric_peak_buckets WHERE second=?", (second,)
            ).fetchone()
            if amount + (previous[0] if previous else 0) > 2**63 - 1:
                raise ValueError("Metric peak limit exceeded")
            connection.execute(
                "INSERT INTO metric_peak_buckets(second,bytes) VALUES(?,?) "
                "ON CONFLICT(second) DO UPDATE SET bytes=bytes+excluded.bytes",
                (second, amount),
            )
        for day in late_days:
            for source in SOURCES[:2]:
                _daily(connection, source, day, reason="late_peak_record")
        cutoff = int(now) - PEAK_WINDOW
        for item in connection.execute(
            "SELECT second,bytes FROM metric_peak_buckets WHERE second<=?", (cutoff,)
        ).fetchall():
            connection.execute(
                "UPDATE metric_daily SET peak_bytes=MAX(peak_bytes,?) WHERE day=? AND source IN ('nginx-apt','nginx-iso')",
                (item["bytes"], _day(item["second"])),
            )
        connection.execute("DELETE FROM metric_peak_buckets WHERE second<=?", (cutoff,))
        recovery_pending = bool(
            state
            and state["recovery_pending"]
            and connection.execute("SELECT count(*) FROM metric_cursors").fetchone()[0]
            != len(SOURCES)
        )
        connection.execute(
            "INSERT INTO metric_rollup_state(id,last_collected,sealed_before,recovery_pending) VALUES(1,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET last_collected=excluded.last_collected,sealed_before=excluded.sealed_before,recovery_pending=excluded.recovery_pending",
            (now, max(cutoff, sealed) if sealed is not None else cutoff, int(recovery_pending)),
        )
        connection.execute(
            "INSERT INTO runtime_snapshots(name,observed_at,payload) VALUES('metrics',?,?) "
            "ON CONFLICT(name) DO UPDATE SET observed_at=excluded.observed_at,payload=excluded.payload",
            (now, json.dumps(snapshot)),
        )


def history(
    connection,
    *,
    period: str = "month",
    year: int | None = None,
    month: int | None = None,
    now: float | None = None,
    max_age: int = 180,
) -> dict:
    stamp = timestamp(now)
    current = datetime.fromtimestamp(stamp, timezone.utc)
    year = current.year if year is None else year
    month = current.month if month is None else month
    if (
        period not in ("month", "year")
        or type(year) is not int
        or not 1970 <= year <= 2100
        or type(month) is not int
        or not 1 <= month <= 12
    ):
        raise ValueError("Invalid bounded history period")
    start = datetime(year, month if period == "month" else 1, 1, tzinfo=timezone.utc)
    length = (
        calendar.monthrange(year, month)[1]
        if period == "month"
        else 366
        if calendar.isleap(year)
        else 365
    )
    end = start + timedelta(days=length)
    rows = connection.execute(
        "SELECT * FROM metric_daily WHERE day>=? AND day<? ORDER BY day,source",
        (start.date().isoformat(), end.date().isoformat()),
    ).fetchall()
    by_day = {}
    for row in rows:
        by_day.setdefault(row["day"], {})[row["source"]] = row
    active_peaks = {}
    for row in connection.execute(
        "SELECT second,bytes FROM metric_peak_buckets WHERE second>=? AND second<?",
        (start.timestamp(), end.timestamp()),
    ):
        day = _day(row["second"])
        active_peaks[day] = max(active_peaks.get(day, 0), row["bytes"])
    days = []
    for index in range(length):
        date = start + timedelta(days=index)
        key, begin = date.date().isoformat(), date.timestamp()
        # A backward clock correction can leave persisted rows in the future.
        # Retain those rows, but exclude them from public values and totals.
        present = by_day.get(key, {}) if begin <= stamp else {}
        observed = {name: row for name, row in present.items() if row["observed"]}
        download = [row for name, row in observed.items() if name.startswith("nginx-")]
        reasons = sorted(
            {reason for row in present.values() for reason in json.loads(row["reasons"])}
        )
        complete = (
            len(observed) == 3
            and not reasons
            and begin + 86400 <= stamp
            and all(
                row["coverage_start"] is not None
                and row["coverage_start"] <= begin
                and row["coverage_end"] >= begin + 86400
                for row in observed.values()
            )
        )
        state = (
            "future"
            if begin > stamp
            else "complete"
            if complete
            else "partial"
            if observed
            else "missing"
        )
        counters = {
            name: sum(json.loads(row["counters"])[name] for row in download) if download else None
            for name in PUBLIC_COUNTERS
        }
        peak_complete = len(download) == 2 and all(row["peak_complete"] for row in download)
        peak = (
            max([active_peaks.get(key, 0), *(row["peak_bytes"] for row in download)])
            if peak_complete
            else None
        )
        days.append(
            {
                "date": key,
                "state": state,
                **counters,
                "peak_completed_bytes_per_second": peak,
                "peak_complete": peak_complete,
                "observed_sources": len(observed),
                "expected_sources": 3,
                "reasons": reasons,
            }
        )
    observed_days = [day for day in days if day["state"] in ("partial", "complete")]
    counts = {
        state: sum(day["state"] == state for day in days)
        for state in ("complete", "partial", "missing", "future")
    }
    totals = {
        key: sum(day[key] for day in days if day[key] is not None)
        if any(day[key] is not None for day in days)
        else None
        for key in PUBLIC_COUNTERS
    }
    peak_complete = bool(observed_days) and all(day["peak_complete"] for day in observed_days)
    summary = {
        "observed_days": len(observed_days),
        **{key + "_days": value for key, value in counts.items()},
        **totals,
        "peak_completed_bytes_per_second": max(
            day["peak_completed_bytes_per_second"] for day in observed_days
        )
        if peak_complete
        else None,
        "peak_complete": peak_complete,
        "coverage": "complete"
        if counts["complete"] == length
        else "partial"
        if observed_days
        else "missing",
    }
    collected = connection.execute(
        "SELECT last_collected FROM metric_rollup_state WHERE id=1"
    ).fetchone()
    last = collected[0] if collected else None
    return {
        "period": period,
        "year": year,
        "month": month if period == "month" else None,
        "start": start.date().isoformat(),
        "end": end.date().isoformat(),
        "generated_at": utc(stamp),
        "collector": {
            "state": "not_configured"
            if last is None
            else "observed"
            if 0 <= stamp - last <= max_age
            else "stale",
            "last_collected_at": utc(last),
        },
        "summary": summary,
        "days": days,
        "network": network_history(connection, [day["date"] for day in days], stamp, max_age),
        "notes": {
            "peak": "Response-completion-second estimate; not sampled network throughput.",
            "coverage": "Counts include only observed dedicated download logs; missing days are not zero or uptime.",
        },
    }
