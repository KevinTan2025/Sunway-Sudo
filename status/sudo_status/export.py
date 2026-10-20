"""Deterministic report export over every scheduled slot of a window."""

from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
from statistics import median

from . import config

DAY = 86400
SAMPLE_FIELDS = (
    "outcome",
    "reason",
    "detail",
    "http_status",
    "elapsed_ms",
    "start_offset_ms",
    "address",
    "target_path",
    "version",
    "commit_sha",
    "clock_synchronized",
    "run_id",
)
SAMPLE_COLUMNS = (
    "slot_utc",
    "series",
    "target",
    "family",
    "outcome",
    "reason",
    "detail",
    "planned",
    "http_status",
    "elapsed_ms",
    "start_offset_ms",
    "address",
    "target_path",
    "version",
    "commit",
    "clock_synchronized",
    "run_id",
)
DEFINITIONS = {
    "scheduled": "Every UTC minute boundary in [start, end) for each series.",
    "settled": "Scheduled slots that had fully elapsed when the export ran.",
    "success": "The frozen success condition held.",
    "failure": "The condition failed while the same-family control check succeeded.",
    "missing": (
        "No valid observation: collector_down (no collector run covered the slot), "
        "collector_late, collector_error, collector_network (control check also failed) "
        "or no_record."
    ),
    "planned": "The slot fell inside a maintenance window registered before it started.",
    "conservative_availability_percent": (
        "success / settled * 100; equal to success / scheduled when the window is complete."
    ),
    "coverage_percent": "(success + failure) / settled * 100.",
    "observed_availability_percent": "success / (success + failure) * 100.",
    "availability_excluding_planned_percent": "success / (settled - planned) * 100.",
}


def utc(moment):
    return datetime.fromtimestamp(moment, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def percent(numerator, denominator):
    return round(numerator * 100 / denominator, 4) if denominator else None


def cell(value):
    if value is None:
        return ""
    if value is True or value is False:
        return "1" if value else "0"
    return str(value)


def planned_slots(maintenance, series, start, end):
    target = series.rsplit("-", 1)[0]
    slots = set()
    for item in maintenance:
        if item["scope"] in ("all", target, series):
            first, last = max(start, item["start_slot"]), min(end, item["end_slot"])
            slots.update(range(first, last, config.SLOT_SECONDS))
    return slots


def grid(store, start, end):
    """Yield one row per scheduled (slot, series); absent observations are derived as missing."""
    runs = [
        (run["first_slot"], run["last_slot"])
        for run in store.runs()
        if run["first_slot"] is not None
    ]
    maintenance = store.maintenance()
    planned = {series: planned_slots(maintenance, series, start, end) for series in config.SERIES}
    for chunk in range(start, end, DAY):
        chunk_end = min(end, chunk + DAY)
        samples = store.samples(chunk, chunk_end)
        for slot in range(chunk, chunk_end, config.SLOT_SECONDS):
            covered = any(first <= slot <= last for first, last in runs)
            for series in config.SERIES:
                sample = samples.get((slot, series)) or {
                    "outcome": "missing",
                    "reason": "no_record" if covered else "collector_down",
                }
                target, family = series.rsplit("-", 1)
                yield {
                    "slot": slot,
                    "series": series,
                    "target": target,
                    "family": family,
                    "planned": slot in planned[series],
                    **{key: sample.get(key) for key in SAMPLE_FIELDS},
                }


class Tally:
    def __init__(self):
        self.outcomes = Counter()
        self.failure_planned = 0
        self.missing_reasons = Counter()
        self.planned = 0
        self.unsynchronized = 0

    def add(self, row):
        self.outcomes[row["outcome"]] += 1
        self.planned += row["planned"]
        self.unsynchronized += row["clock_synchronized"] == 0
        if row["outcome"] == "failure" and row["planned"]:
            self.failure_planned += 1
        if row["outcome"] == "missing":
            self.missing_reasons[row["reason"]] += 1

    def summary(self, scheduled, settled):
        success, failure = self.outcomes["success"], self.outcomes["failure"]
        return {
            "scheduled": scheduled,
            "settled": settled,
            "success": success,
            "failure_unplanned": failure - self.failure_planned,
            "failure_planned": self.failure_planned,
            "missing": self.outcomes["missing"],
            "missing_by_reason": dict(sorted(self.missing_reasons.items())),
            "planned_slots": self.planned,
            "clock_unsynchronized": self.unsynchronized,
            "conservative_availability_percent": percent(success, settled),
            "coverage_percent": percent(success + failure, settled),
            "observed_availability_percent": percent(success, success + failure),
            "availability_excluding_planned_percent": percent(success, settled - self.planned),
        }


class Incidents:
    """Contiguous runs of failed or missing slots per series."""

    def __init__(self):
        self.open = {}
        self.closed = []

    def add(self, row):
        kind = None if row["outcome"] == "success" else row["outcome"]
        current = self.open.get(row["series"])
        if current and current["kind"] != kind:
            self.closed.append(self.open.pop(row["series"]))
            current = None
        if kind is None:
            return
        if current is None:
            current = self.open[row["series"]] = {
                "series": row["series"],
                "kind": kind,
                "start": row["slot"],
                "slots": 0,
                "planned_slots": 0,
                "reasons": set(),
            }
        current["end"] = row["slot"] + config.SLOT_SECONDS
        current["slots"] += 1
        current["planned_slots"] += row["planned"]
        current["reasons"].add(row["reason"])

    def finish(self):
        order = {series: index for index, series in enumerate(config.SERIES)}
        return sorted(
            [*self.closed, *self.open.values()],
            key=lambda run: (order[run["series"]], run["start"]),
        )


def csv_text(header, rows):
    text = io.StringIO(newline="")
    writer = csv.writer(text, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    return text.getvalue().encode()


def write_atomic(path, content):
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(content)
    os.replace(temporary, path)


def export(store, out_dir, *, start, end, now, name, protocol_hash=None):
    if start % config.SLOT_SECONDS or end % config.SLOT_SECONDS or end <= start:
        raise ValueError("export_range_must_cover_whole_minutes")
    settled_end = max(start, min(end, int(now // config.SLOT_SECONDS) * config.SLOT_SECONDS))
    scheduled = (end - start) // config.SLOT_SECONDS
    settled = (settled_end - start) // config.SLOT_SECONDS
    tallies = {series: Tally() for series in config.SERIES}
    incidents = Incidents()
    offsets = []

    def sample_rows():
        for row in grid(store, start, settled_end):
            tallies[row["series"]].add(row)
            incidents.add(row)
            if row["start_offset_ms"] is not None:
                offsets.append(row["start_offset_ms"])
            yield [
                cell(value)
                for value in (
                    utc(row["slot"]),
                    row["series"],
                    row["target"],
                    row["family"],
                    row["outcome"],
                    row["reason"],
                    row["detail"],
                    row["planned"],
                    *(row[key] for key in SAMPLE_FIELDS[3:]),
                )
            ]

    files = {"samples.csv": csv_text(SAMPLE_COLUMNS, sample_rows())}
    found = incidents.finish()
    files["incidents.csv"] = csv_text(
        ("series", "kind", "start_utc", "end_utc", "slots", "planned_slots", "reasons"),
        (
            (
                run["series"],
                run["kind"],
                utc(run["start"]),
                utc(run["end"]),
                run["slots"],
                run["planned_slots"],
                ";".join(sorted(run["reasons"])),
            )
            for run in found
        ),
    )
    files["controls.csv"] = csv_text(
        ("slot_utc", "family", "outcome", "target", "reason"),
        (
            (
                utc(item["slot"]),
                item["family"],
                item["outcome"],
                cell(item["target"]),
                item["reason"],
            )
            for item in store.controls(start, settled_end)
        ),
    )
    covering = [
        run
        for run in store.runs()
        if run["first_slot"] is not None
        and run["first_slot"] < settled_end
        and run["last_slot"] >= start
    ]
    summary = {
        "format": 1,
        "window": {
            "name": name,
            "start_utc": utc(start),
            "end_utc": utc(end),
            "scheduled_slots_per_series": scheduled,
            "settled_slots_per_series": settled,
            "complete": settled == scheduled,
        },
        "protocol_hash": protocol_hash or config.protocol_hash(),
        "protocol_hashes_observed": sorted({run["protocol_hash"] for run in covering}),
        "collector_versions": sorted({run["collector_version"] for run in covering}),
        "collector_runs": len(covering),
        "series": {series: tallies[series].summary(scheduled, settled) for series in config.SERIES},
        "alignment": {
            "observed_samples": len(offsets),
            "median_start_offset_ms": median(offsets) if offsets else None,
            "max_start_offset_ms": max(offsets) if offsets else None,
        },
        "incidents": len(found),
        "files": {
            filename: {
                "sha256": hashlib.sha256(content).hexdigest(),
                "rows": content.count(b"\n") - 1,
            }
            for filename, content in files.items()
        },
        "definitions": DEFINITIONS,
    }
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for filename, content in files.items():
        write_atomic(out_dir / filename, content)
    write_atomic(
        out_dir / "summary.json",
        (json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n").encode(),
    )
    return summary
