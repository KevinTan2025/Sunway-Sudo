"""Bounded, read-only aggregation; no raw log lines, addresses or paths escape.

Nginx inputs MUST be dedicated APT/ISO download logs, excluding probes/UI/API.
ACNG's request efficiency is its report's I/O-record estimate, not per-request
cache-hit classification. Both counters and the distinct byte estimate are kept.
"""

from dataclasses import dataclass
from datetime import datetime
import gzip
import math
from pathlib import Path
import re

from .timestamps import timestamp


@dataclass(frozen=True)
class MetricsSettings:
    nginx_logs: tuple[Path, ...] = ()
    acng_logs: tuple[Path, ...] = ()
    window_seconds: int = 86400
    max_log_bytes: int = 16 * 1024**2

    def __post_init__(self):
        if (
            not 60 <= self.window_seconds <= 31 * 86400
            or not 1024 <= self.max_log_bytes <= 128 * 1024**2
        ):
            raise ValueError("Invalid metrics collection bounds")
        for paths in (self.nginx_logs, self.acng_logs):
            if len(paths) > 64 or len(set(map(str, paths))) != len(paths):
                raise ValueError("Metric sources must be a bounded, unique list of log files")


def _lines(paths: tuple[Path, ...], maximum: int):
    """An explicit source set is all-or-nothing; missing rotations cannot be hidden."""
    seen = set()
    consumed = 0
    for item in paths:
        path = Path(item)
        if path.is_symlink() or not path.is_file():
            raise ValueError("source_unavailable")
        stat = path.stat()
        identity = (stat.st_dev, stat.st_ino)
        if identity in seen:
            raise ValueError("duplicate_source")
        seen.add(identity)
        if stat.st_size > maximum:
            raise ValueError("source_limit_exceeded")
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rb") as source:
            while line := source.readline(16385):
                consumed += len(line)
                if len(line) > 16384 or consumed > maximum:
                    raise ValueError("source_limit_exceeded")
                if not line.endswith(b"\n"):
                    # An active writer can be in the middle of its final record.
                    raise ValueError("source_incomplete")
                yield line.decode("ascii")


def _unknown(keys: tuple[str, ...], state: str) -> dict:
    return {"state": state, "coverage": "unknown", "last_event_at": None, **dict.fromkeys(keys)}


NGINX_KEYS = (
    "requests",
    "download_bytes",
    "http_4xx",
    "http_5xx",
    "peak_completed_bytes_per_second",
)
ACNG_KEYS = (
    "upstream_bytes",
    "served_bytes",
    "error_bytes",
    "incoming_records",
    "outgoing_records",
    "cache_hit_ratio",
    "byte_reuse_ratio",
)
CACHE_BASIS = "acng_log_request_efficiency_estimate"


def _nginx(settings: MetricsSettings, start: float, end: float) -> dict:
    if not settings.nginx_logs:
        return _unknown(NGINX_KEYS, "not_configured")
    total = dict.fromkeys(NGINX_KEYS, 0)
    first, last, records = None, None, 0
    completed = {}
    try:
        for line in _lines(settings.nginx_logs, settings.max_log_bytes):
            fields = line.split()
            if len(fields) != 5:
                raise ValueError("invalid_log_record")
            date, method, code, count, duration = fields
            dt = datetime.fromisoformat(date.replace("Z", "+00:00"))
            if dt.tzinfo is None or not re.fullmatch(r"[A-Z]{1,20}", method):
                raise ValueError("invalid_log_record")
            status, amount, seconds = int(code), int(count), float(duration)
            when = dt.timestamp()
            if (
                not 100 <= status <= 599
                or amount < 0
                or not math.isfinite(seconds)
                or seconds < 0
                or when > end + 5
            ):
                raise ValueError("invalid_log_record")
            first = when if first is None else min(first, when)
            if not start <= when <= end:
                continue
            records += 1
            last = when if last is None else max(last, when)
            total["requests"] += 1
            total["http_4xx"] += int(400 <= status < 500)
            total["http_5xx"] += int(500 <= status < 600)
            if method == "GET" and status in (200, 206):
                total["download_bytes"] += amount
                second = int(when)
                completed[second] = completed.get(second, 0) + amount
        if not records:
            return _unknown(NGINX_KEYS, "no_samples")
        total["peak_completed_bytes_per_second"] = max(completed.values(), default=0)
        return {
            "state": "observed",
            "coverage": "bounded_log_window" if first <= start else "partial_log_window",
            "last_event_at": last,
            **total,
        }
    except (OSError, ValueError, OverflowError, UnicodeError, EOFError):
        return _unknown(NGINX_KEYS, "source_unavailable_or_invalid")


def _acng(settings: MetricsSettings, start: float, end: float) -> dict:
    if not settings.acng_logs:
        return {**_unknown(ACNG_KEYS, "not_configured"), "cache_hit_ratio_basis": CACHE_BASIS}
    first, last, records = None, None, 0
    incoming = outgoing = upstream = served = errors = 0
    try:
        for line in _lines(settings.acng_logs, settings.max_log_bytes):
            # VerboseLog=0 is required. Never accept/store a client or URL column.
            match = re.fullmatch(r"(\d+)\|([IOE])\|(\d+)\r?\n", line)
            if match is None:
                raise ValueError("invalid_or_nonprivate_acng_record")
            when, direction, amount = int(match[1]), match[2], int(match[3])
            if when > end + 5:
                raise ValueError("invalid_log_record")
            first = when if first is None else min(first, when)
            if not start <= when <= end:
                continue
            records += 1
            last = when if last is None else max(last, when)
            if direction == "I":
                incoming += 1
                upstream += amount
            elif direction == "O":
                outgoing += 1
                served += amount
            else:
                errors += amount
        if not records:
            result = _unknown(ACNG_KEYS, "no_samples")
        else:
            # Same formulas as ACNG 3.7.5 aclogger.cc::GetStatReport.
            request_total, byte_total = max(incoming, outgoing), max(upstream, served)
            result = {
                "state": "observed",
                "coverage": "bounded_log_window" if first <= start else "partial_log_window",
                "last_event_at": last,
                "upstream_bytes": upstream,
                "served_bytes": served,
                "error_bytes": errors,
                "incoming_records": incoming,
                "outgoing_records": outgoing,
                "cache_hit_ratio": (request_total - incoming) / request_total
                if request_total
                else None,
                "byte_reuse_ratio": (byte_total - upstream) / byte_total if byte_total else None,
            }
    except (OSError, ValueError, OverflowError, UnicodeError, EOFError):
        result = _unknown(ACNG_KEYS, "source_unavailable_or_invalid")
    return {**result, "cache_hit_ratio_basis": CACHE_BASIS}


def collect_metrics(settings: MetricsSettings, *, now: float | None = None) -> dict:
    end = timestamp(now)
    start = max(0, end - settings.window_seconds)
    nginx, acng = _nginx(settings, start, end), _acng(settings, start, end)
    return {
        "generated_at": end,
        "window_start": start,
        "window_seconds": end - start,
        "sources": {"nginx": nginx, "acng": acng},
        "stats": {
            "download_bytes": nginx["download_bytes"],
            "cache_hit_ratio": acng["cache_hit_ratio"],
        },
        "notes": {
            "download_bytes": "Successful GET response body bytes in supplied dedicated download logs; excludes HEAD and errors.",
            "cache_hit_ratio": "ACNG report estimate: (max(outgoing records, incoming records) - incoming records) / max. Not individual request classification.",
            "acng_scope": "All ACNG transfers in the supplied logs, including local metadata probes and maintenance; not exclusively public client traffic.",
            "peak_completed_bytes_per_second": "Peak body bytes assigned to response-completion seconds; not sampled network throughput.",
            "coverage": "Supplied bounded log files only; rotation gaps cannot be inferred. No samples is unknown, not zero traffic.",
        },
    }
