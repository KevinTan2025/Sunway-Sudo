"""Recorded performance experiments, read from one JSON file per run.

Operators copy each finished run, including failed and interrupted ones, into
the benchmark directory beside the database. Files that do not match the
schema are counted and skipped; nothing is inferred to fill them in.

Run schema (version 1):
    kind         "http" (one object download) or "iperf3" (network baseline)
    condition    http: "direct", "cold" or "warm"; iperf3: "baseline"
    client       short lowercase label for the measuring host
    family       "ipv4" or "ipv6"
    started_at   UTC timestamp ending in "Z"
    status       "ok", "failed" or "interrupted"
    commit       deployed 40-character commit, or null for "direct"
    object       http only: {"path", "bytes", "sha256"} of the verified file
    ttfb_seconds, total_seconds, bytes, throughput_bits_per_second
                 measurements, null where the run did not produce them
"""

from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import statistics
import stat

from .timestamps import utc

MAX_FILES = 1000
MAX_BYTES = 16 * 1024
CONDITIONS = {"http": ("direct", "cold", "warm"), "iperf3": ("baseline",)}
FIELDS = {
    "schema",
    "kind",
    "condition",
    "client",
    "family",
    "started_at",
    "status",
    "commit",
    "object",
    "ttfb_seconds",
    "total_seconds",
    "bytes",
    "throughput_bits_per_second",
}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}\.json")
CLIENT = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
PATH = re.compile(r"/[A-Za-z0-9._~+/-]{1,400}")
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z")


def _measure(value, *, integer=False):
    if value is None:
        return None
    if type(value) is bool or not isinstance(value, int if integer else (int, float)):
        raise ValueError("Invalid measurement")
    if not math.isfinite(value) or value < 0:
        raise ValueError("Invalid measurement")
    return value


def parse_run(document) -> dict:
    if not isinstance(document, dict) or set(document) != FIELDS or document["schema"] != 1:
        raise ValueError("Unexpected benchmark fields")
    kind, condition = document["kind"], document["condition"]
    if kind not in CONDITIONS or condition not in CONDITIONS[kind]:
        raise ValueError("Unexpected benchmark condition")
    if (
        not isinstance(document["client"], str)
        or not CLIENT.fullmatch(document["client"])
        or document["family"] not in ("ipv4", "ipv6")
        or document["status"] not in ("ok", "failed", "interrupted")
        or not isinstance(document["started_at"], str)
        or not STAMP.fullmatch(document["started_at"])
    ):
        raise ValueError("Invalid benchmark identity")
    started = datetime.fromisoformat(document["started_at"].replace("Z", "+00:00"))
    commit = document["commit"]
    if not (
        commit is None
        and condition == "direct"
        or isinstance(commit, str)
        and COMMIT.fullmatch(commit)
    ):
        raise ValueError("Invalid benchmark commit")
    item = document["object"]
    if kind == "http":
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "bytes", "sha256"}
            or not isinstance(item["path"], str)
            or not PATH.fullmatch(item["path"])
            or ".." in item["path"].split("/")
            or not isinstance(item["sha256"], str)
            or not SHA256.fullmatch(item["sha256"])
        ):
            raise ValueError("Invalid benchmark object")
        item = {**item, "bytes": _measure(item["bytes"], integer=True)}
    elif item is not None:
        raise ValueError("A network baseline has no object")
    run = {
        "kind": kind,
        "condition": condition,
        "client": document["client"],
        "family": document["family"],
        "started_at": utc(started.astimezone(timezone.utc).timestamp()),
        "status": document["status"],
        "commit": commit,
        "object": item,
        "ttfb_seconds": _measure(document["ttfb_seconds"]),
        "total_seconds": _measure(document["total_seconds"]),
        "bytes": _measure(document["bytes"], integer=True),
        "throughput_bits_per_second": _measure(document["throughput_bits_per_second"]),
    }
    if run["status"] == "ok" and (
        run["total_seconds"] is None
        or run["throughput_bits_per_second"] is None
        or kind == "http"
        and (run["ttfb_seconds"] is None or run["bytes"] != item["bytes"])
    ):
        raise ValueError("A successful run needs complete measurements")
    return run


def _median(values):
    present = [value for value in values if value is not None]
    return statistics.median(present) if present else None


def summary(runs: list[dict]) -> dict:
    result = {}
    for kind, conditions in CONDITIONS.items():
        result[kind] = {}
        for condition in conditions:
            group = [run for run in runs if run["kind"] == kind and run["condition"] == condition]
            ok = [run for run in group if run["status"] == "ok"]
            result[kind][condition] = {
                "runs": len(group),
                "ok": len(ok),
                "failed": sum(run["status"] == "failed" for run in group),
                "interrupted": sum(run["status"] == "interrupted" for run in group),
                "median_ttfb_seconds": _median(run["ttfb_seconds"] for run in ok),
                "median_total_seconds": _median(run["total_seconds"] for run in ok),
                "median_throughput_bits_per_second": _median(
                    run["throughput_bits_per_second"] for run in ok
                ),
            }
    return result


def load(directory: Path, now: float) -> dict:
    runs, rejected = [], 0
    names = []
    if directory.is_dir() and not directory.is_symlink():
        # Dot files are copies in progress or editor leftovers, not runs.
        names = sorted(path.name for path in directory.iterdir() if not path.name.startswith("."))
    for name in names[:MAX_FILES]:
        path = directory / name
        try:
            metadata = path.lstat()
            if not NAME.fullmatch(name) or not stat.S_ISREG(metadata.st_mode):
                raise ValueError("Unexpected benchmark entry")
            if metadata.st_size > MAX_BYTES:
                raise ValueError("Benchmark file exceeds bound")
            runs.append(parse_run(json.loads(path.read_bytes())))
        except (OSError, ValueError, KeyError, TypeError):
            rejected += 1
    rejected += max(0, len(names) - MAX_FILES)
    runs.sort(key=lambda run: (run["started_at"], run["kind"], run["condition"]))
    return {
        "period": "benchmarks",
        "generated_at": utc(now),
        "runs": runs,
        "rejected": rejected,
        "summary": summary(runs),
    }
