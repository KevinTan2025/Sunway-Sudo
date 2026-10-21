"""Cumulative anonymous traffic counters for the private node exporter.

The textfile collector reads every ``*.prom`` file in one directory, so the
file is replaced by rename and is never observed half written. Totals are sums
of the daily rollups and only fall if an older database is restored.
"""

import json
import math
import os
from pathlib import Path

from .database import check_schema, connect
from .rollups import COUNTERS, SOURCES

ROUTES = {"nginx-apt": "apt", "nginx-iso": "iso"}
FAMILIES = (
    (
        "sudo_download_requests_total",
        "counter",
        "Download requests logged by Nginx, counted when collected.",
    ),
    (
        "sudo_download_errors_total",
        "counter",
        "Download responses with a 4xx or 5xx status, counted when collected.",
    ),
    (
        "sudo_download_bytes_total",
        "counter",
        "Body bytes of completed GET responses with status 200 or 206.",
    ),
    (
        "sudo_cache_served_bytes_total",
        "counter",
        "Bytes Apt-Cacher NG sent to clients, including local metadata checks.",
    ),
    (
        "sudo_cache_upstream_bytes_total",
        "counter",
        "Bytes Apt-Cacher NG fetched from upstream mirrors.",
    ),
    (
        "sudo_metrics_collected_timestamp_seconds",
        "gauge",
        "Unix time of the last committed traffic collection.",
    ),
)


def totals(connection) -> tuple[dict[str, dict[str, int]], float | None]:
    check_schema(connection)
    sums = {source: dict.fromkeys(COUNTERS, 0) for source in SOURCES}
    for row in connection.execute("SELECT source,counters FROM metric_daily"):
        if row["source"] in sums:
            counters = json.loads(row["counters"])
            for key in COUNTERS:
                sums[row["source"]][key] += int(counters.get(key, 0))
    state = connection.execute(
        "SELECT last_collected FROM metric_rollup_state WHERE id=1"
    ).fetchone()
    return sums, state["last_collected"] if state else None


def render(sums: dict[str, dict[str, int]], collected: float | None) -> str:
    samples = {name: [] for name, _, _ in FAMILIES}
    for source, route in ROUTES.items():
        values = sums[source]
        samples["sudo_download_requests_total"].append((f'route="{route}"', values["requests"]))
        for status in ("4xx", "5xx"):
            samples["sudo_download_errors_total"].append(
                (f'route="{route}",class="{status}"', values["http_" + status])
            )
        samples["sudo_download_bytes_total"].append((f'route="{route}"', values["download_bytes"]))
    samples["sudo_cache_served_bytes_total"].append(("", sums["acng"]["served_bytes"]))
    samples["sudo_cache_upstream_bytes_total"].append(("", sums["acng"]["upstream_bytes"]))
    if collected is not None and math.isfinite(collected):
        samples["sudo_metrics_collected_timestamp_seconds"].append(("", round(collected, 3)))
    lines = []
    for name, kind, text in FAMILIES:
        if not samples[name]:
            continue
        lines += [f"# HELP {name} {text}", f"# TYPE {name} {kind}"]
        lines += [
            f"{name}{{{labels}}} {value}" if labels else f"{name} {value}"
            for labels, value in samples[name]
        ]
    return "\n".join(lines) + "\n"


def write(db_path: Path, target: Path) -> None:
    if target.suffix != ".prom" or target.is_symlink():
        raise ValueError("Textfile target must be a regular .prom file")
    with connect(db_path, readonly=True) as connection:
        connection.execute("BEGIN")
        content = render(*totals(connection)).encode()
    # The collector skips names that do not end in .prom, so the temporary file
    # is never read; the exporter account needs read access to the final file.
    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    descriptor = os.open(
        temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o644
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            if hasattr(os, "fchmod"):
                os.fchmod(stream.fileno(), 0o644)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
