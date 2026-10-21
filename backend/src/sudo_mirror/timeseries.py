"""Bounded public time series read from the private Prometheus.

Only fixed PromQL expressions run; callers choose one of five ranges. Missing
samples stay null, and traffic is hidden where the collector stopped instead of
being drawn as zero.
"""

import http.client
import json
import math
import threading
import time
from urllib.parse import urlencode

from .timestamps import utc

HOST, PORT = "127.0.0.1", 9090
RANGES = {
    "1h": (3600, 60),
    "6h": (21600, 60),
    "24h": (86400, 300),
    "7d": (604800, 1800),
    "30d": (2592000, 7200),
}
READ_LIMIT = 2 * 1024 * 1024
TIMEOUT = 2
BUDGET = 6
CACHE_SECONDS = 30
STALE_SECONDS = 180
MOUNTS = {"system": "/", "iso": "/srv/mirror", "apt": "/var/cache/sudoapt"}
COLLECTED = "max(sudo_metrics_collected_timestamp_seconds)"
TRAFFIC = (
    "requests_apt",
    "requests_iso",
    "errors_4xx",
    "errors_5xx",
    "download_apt",
    "download_iso",
    "cache_served",
    "cache_upstream",
)
SERIES = (
    *TRAFFIC,
    "cache_reuse",
    "network_tx",
    "network_rx",
    "cpu",
    "memory",
    *(f"disk_{name}" for name in MOUNTS),
)


def expressions(interfaces: tuple[str, ...]) -> dict[str, str]:
    # "{window}" is the only substitution; it is derived from the fixed range.
    queries = {
        "requests_apt": 'sum(rate(sudo_download_requests_total{route="apt"}[{window}])) * 60',
        "requests_iso": 'sum(rate(sudo_download_requests_total{route="iso"}[{window}])) * 60',
        "errors_4xx": 'sum(rate(sudo_download_errors_total{class="4xx"}[{window}])) * 60',
        "errors_5xx": 'sum(rate(sudo_download_errors_total{class="5xx"}[{window}])) * 60',
        "download_apt": 'sum(rate(sudo_download_bytes_total{route="apt"}[{window}]))',
        "download_iso": 'sum(rate(sudo_download_bytes_total{route="iso"}[{window}]))',
        "cache_served": "sum(rate(sudo_cache_served_bytes_total[{window}]))",
        "cache_upstream": "sum(rate(sudo_cache_upstream_bytes_total[{window}]))",
        "collected": COLLECTED,
        "cpu": '1 - avg(rate(node_cpu_seconds_total{mode="idle"}[{window}]))',
        "memory": "1 - sum(node_memory_MemAvailable_bytes) / sum(node_memory_MemTotal_bytes)",
    }
    for name, mount in MOUNTS.items():
        selector = f'{{mountpoint="{mount}"}}'
        queries[f"disk_{name}"] = (
            f"1 - max(node_filesystem_avail_bytes{selector})"
            f" / max(node_filesystem_size_bytes{selector})"
        )
    if interfaces:
        # Interface names are validated in settings; only "." is a regex token.
        devices = "|".join(name.replace(".", "\\\\.") for name in interfaces)
        for name, direction in (("network_tx", "transmit"), ("network_rx", "receive")):
            queries[name] = (
                f'sum(rate(node_network_{direction}_bytes_total{{device=~"{devices}"}}[{{window}}]))'
            )
    return queries


def _number(value) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError("Invalid Prometheus sample") from None
    return number if math.isfinite(number) else None


def parse_matrix(payload: bytes, timestamps: list[int]) -> list[float | None]:
    body = json.loads(payload)
    if not isinstance(body, dict) or body.get("status") != "success":
        raise ValueError("Prometheus query failed")
    data = body.get("data")
    if not isinstance(data, dict) or data.get("resultType") != "matrix":
        raise ValueError("Unexpected Prometheus result")
    result = data.get("result")
    if not isinstance(result, list) or len(result) > 1:
        raise ValueError("Unexpected Prometheus result")
    rows = result[0].get("values") if result and isinstance(result[0], dict) else []
    if not isinstance(rows, list):
        raise ValueError("Unexpected Prometheus result")
    known = dict.fromkeys(timestamps)
    for row in rows:
        if not isinstance(row, list) or len(row) != 2:
            raise ValueError("Unexpected Prometheus sample")
        key = _number(row[0])
        if key is not None and round(key) in known:
            known[round(key)] = _number(row[1])
    return list(known.values())


def _query_range(query: str, start: int, end: int, step: int, timeout: float) -> bytes:
    # HTTPConnection never reads proxy settings or follows redirects, and the
    # endpoint is fixed; no caller input reaches the URL except the range.
    connection = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    deadline = time.monotonic() + timeout
    target = "/api/v1/query_range?" + urlencode(
        {"query": query, "start": start, "end": end, "step": step}
    )
    try:
        connection.request(
            "GET", target, headers={"Accept": "application/json", "Connection": "close"}
        )
        response = connection.getresponse()
        if (
            response.status != 200
            or response.getheader("Content-Encoding", "identity") != "identity"
        ):
            raise OSError("Prometheus unavailable")
        parts, size = [], 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Prometheus timed out")
            if connection.sock is not None:
                connection.sock.settimeout(remaining)
            chunk = response.read1(min(65536, READ_LIMIT + 1 - size))
            if not chunk:
                break
            parts.append(chunk)
            size += len(chunk)
            if size > READ_LIMIT:
                raise ValueError("Prometheus response exceeds bound")
        return b"".join(parts)
    finally:
        connection.close()


def build(window: str, interfaces: tuple[str, ...], now: float, fetch=_query_range) -> dict:
    span, step = RANGES[window]
    end = int(now // step * step)
    start = end - span
    timestamps = list(range(start, end + 1, step))
    rate_window = f"{max(step, 300)}s"
    deadline = time.monotonic() + BUDGET
    values, failed = {}, []
    for name, query in expressions(interfaces).items():
        remaining = deadline - time.monotonic()
        try:
            if remaining <= 0:
                raise TimeoutError("Prometheus query budget exhausted")
            payload = fetch(
                query.replace("{window}", rate_window), start, end, step, min(TIMEOUT, remaining)
            )
            values[name] = parse_matrix(payload, timestamps)
        except (OSError, ValueError, http.client.HTTPException):
            values[name], failed = [None] * len(timestamps), [*failed, name]
    collected = values.pop("collected")
    for index, stamp in enumerate(timestamps):
        # A halted collector leaves its totals in place; hide the flat line.
        if collected[index] is None or stamp - collected[index] > STALE_SECONDS:
            for name in TRAFFIC:
                values[name][index] = None
    for name in ("cpu", "memory", *(f"disk_{mount}" for mount in MOUNTS)):
        # Counter jitter can put idle time a hair above the elapsed time.
        values[name] = [
            None if value is None else max(0.0, min(1.0, value)) for value in values[name]
        ]
    values["cache_reuse"] = [
        None
        if served is None or upstream is None or served <= 0
        else max(0.0, min(1.0, 1 - upstream / served))
        for served, upstream in zip(values["cache_served"], values["cache_upstream"])
    ]
    missing = set(failed)
    if "collected" in missing:
        missing |= set(TRAFFIC)
    if missing & {"cache_served", "cache_upstream"}:
        missing.add("cache_reuse")
    if not interfaces:
        missing |= {"network_tx", "network_rx"}
        values["network_tx"] = values["network_rx"] = [None] * len(timestamps)
    # Range points sit on step boundaries, up to two hours back for 30 days, so
    # freshness is read at the current second rather than at the last boundary.
    current = int(now)
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or "collected" in failed:
            raise TimeoutError("Collection freshness unavailable")
        payload = fetch(COLLECTED, current, current, step, min(TIMEOUT, remaining))
        latest = parse_matrix(payload, [current])[0]
    except (OSError, ValueError, http.client.HTTPException):
        latest = None
    queries = len(expressions(interfaces))
    return {
        "period": "live",
        "range": window,
        "state": "unavailable" if len(failed) == queries else "partial" if failed else "ok",
        "generated_at": utc(now),
        "start": start,
        "end": end,
        "step": step,
        "timestamps": timestamps,
        "series": {
            name: [None if value is None else round(value, 6) for value in values[name]]
            for name in SERIES
        },
        "unavailable": sorted(missing & set(SERIES)),
        "traffic_collected_at": utc(latest),
    }


class LiveSeries:
    """Share one bounded Prometheus read per range across concurrent requests."""

    def __init__(self, interfaces: tuple[str, ...], fetch=_query_range, clock=time.time):
        self.interfaces, self.fetch, self.clock = interfaces, fetch, clock
        self.lock = threading.Lock()
        self.cache: dict[str, tuple[float, dict]] = {}

    def get(self, window: str) -> dict:
        if window not in RANGES:
            raise ValueError("Unsupported live range")
        with self.lock:
            cached = self.cache.get(window)
            if cached and cached[0] > time.monotonic():
                return cached[1]
            result = build(window, self.interfaces, self.clock(), self.fetch)
            self.cache[window] = (time.monotonic() + CACHE_SECONDS, result)
            return result
