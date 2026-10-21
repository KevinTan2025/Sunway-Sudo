"""Static public status page in the SUDO interface style. No scripts, no client data."""

from datetime import datetime, timedelta, timezone
from html import escape
import json
import math
import os
from pathlib import Path
import statistics

from . import VERSION, config
from .export import planned_slots

HOUR, DAY = 3600, 86400
LATENCY_BUCKET = 300
MYT = timezone(timedelta(hours=8))
STALE_AFTER = 180
FONTS = (
    ("Inter Variable", "inter-latin-wght-normal.woff2", "100 900"),
    ("JetBrains Mono Variable", "jetbrains-mono-latin-wght-normal.woff2", "100 800"),
    ("M PLUS Rounded 1c", "m-plus-rounded-1c-latin-800-normal.woff2", "800"),
)
STATES = {
    "up": ("Up", "good"),
    "degraded": ("Partly failing", "warning"),
    "down": ("Down", "danger"),
    "no_data": ("No data", "neutral"),
}
FAMILY_LABELS = {"v4": "IPv4", "v6": "IPv6"}

LIGHT = """
--bg:#fffdf7;--surface:#fff;--surface-sunken:#f3efe4;--ink:#1f2028;--ink-soft:#3c3e49;
--ink-muted:#5b5e6b;--line:#1f2028;--line-soft:#ddd7c8;--shadow-color:#1f2028;--brand:#127369;
--brand-soft:#d3efe9;--good-bg:#daf4e4;--good-ink:#12603a;--good-solid:#1f9d58;
--warning-bg:#fff1c2;--warning-ink:#6e4a00;--warning-solid:#e0a100;--danger-bg:#ffe0e6;
--danger-ink:#9c1736;--danger-solid:#d93a4f;--neutral-bg:#eeebe1;--neutral-ink:#474955;
--neutral-solid:#8a8c97;--active-bg:#dcf1fa;--focus:#df3f76;--series-1:#008a7a;--series-2:#eb6834;
color-scheme:light;"""
DARK = """
--bg:#15161c;--surface:#20212a;--surface-sunken:#191a21;--ink:#f3efe4;--ink-soft:#d8d4c8;
--ink-muted:#aaa79a;--line:#d8d4c8;--line-soft:#3a3b46;--shadow-color:#050507;--brand:#3cc4b1;
--brand-soft:#173b37;--good-bg:#173a2a;--good-ink:#8fe0b2;--good-solid:#3ccf7f;
--warning-bg:#3a3014;--warning-ink:#f6d173;--warning-solid:#f2b93a;--danger-bg:#431c25;
--danger-ink:#ffa6b4;--danger-solid:#ff6b7f;--neutral-bg:#2a2b35;--neutral-ink:#c9c6bb;
--neutral-solid:#8a8c97;--active-bg:#163646;--focus:#ff6f9c;--series-1:#1fa797;--series-2:#d95926;
color-scheme:dark;"""
STYLE = (
    ":root{--font-sans:'Inter Variable',Inter,ui-sans-serif,system-ui,-apple-system,'Segoe UI',"
    "sans-serif;--font-display:'M PLUS Rounded 1c','Inter Variable',ui-rounded,system-ui,sans-serif;"
    "--font-mono:'JetBrains Mono Variable',ui-monospace,'Cascadia Code',Consolas,monospace;"
    + LIGHT
    + "}@media (prefers-color-scheme:dark){:root{"
    + DARK
    + """}}
*,*::before,*::after{box-sizing:border-box}
html{font-family:var(--font-sans);background:var(--bg);-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font-size:1rem;line-height:1.6}
a{color:var(--brand);font-weight:650}
h1,h2,p{margin:0}
h1,h2{font-family:var(--font-display);font-weight:800;line-height:1.15}
h1{font-size:clamp(2rem,1.5rem + 2vw,3rem)}
h2{font-size:1.375rem;margin-bottom:14px}
.page{max-width:1080px;margin:0 auto;padding:clamp(16px,4vw,44px)}
.masthead{display:grid;gap:12px;margin-bottom:28px}
.eyebrow{font-family:var(--font-mono);font-size:.8125rem;font-weight:700;letter-spacing:.06em;
text-transform:uppercase;color:var(--ink-muted)}
.lede{color:var(--ink-soft);max-width:60ch}
.notice{padding:12px 16px;border:2px solid var(--line);border-radius:6px;background:var(--active-bg);
box-shadow:2px 2px 0 var(--shadow-color);max-width:72ch}
.card{border:2px solid var(--line);border-radius:8px;background:var(--surface);
box-shadow:6px 6px 0 var(--shadow-color);padding:clamp(16px,3vw,26px);margin-bottom:26px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:10px 8px;border-bottom:1.5px solid var(--line-soft);vertical-align:middle}
thead th{font-family:var(--font-mono);font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;
color:var(--ink-muted)}
.badge{display:inline-flex;align-items:center;gap:7px;padding:3px 9px;border:1.5px solid currentColor;
border-radius:4px;font-size:.8125rem;font-weight:700;white-space:nowrap}
.badge::before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor}
.tone-good{color:var(--good-ink);background:var(--good-bg)}
.tone-warning{color:var(--warning-ink);background:var(--warning-bg)}
.tone-danger{color:var(--danger-ink);background:var(--danger-bg)}
.tone-neutral{color:var(--neutral-ink);background:var(--neutral-bg)}
.since,.meta{display:block;font-size:.8125rem;color:var(--ink-muted)}
.mono{font-family:var(--font-mono);font-size:.875rem}
.strip-row{display:grid;grid-template-columns:minmax(120px,190px) 1fr;gap:12px;align-items:center;
padding:8px 0;border-bottom:1.5px solid var(--line-soft)}
.strip{display:grid;grid-auto-flow:column;grid-auto-columns:1fr;gap:3px}
.cell{height:28px;border:1.5px solid var(--line);border-radius:3px}
.cell.good{background:var(--good-solid)}
.cell.danger{background:var(--danger-solid)}
.cell.missing{background:repeating-linear-gradient(135deg,var(--neutral-bg) 0 4px,var(--neutral-solid) 4px 6px)}
.cell.empty{background:var(--surface-sunken);border-color:var(--line-soft)}
.strip .cell{position:relative;cursor:default}
.strip .cell:hover,.strip .cell:focus-visible{transform:translate(-2px,-2px);
box-shadow:3px 3px 0 var(--shadow-color);z-index:2}
.strip .cell:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.tip{display:none;position:absolute;bottom:calc(100% + 10px);left:50%;transform:translateX(-50%);
width:max-content;max-width:min(320px,86vw);padding:9px 12px;border:2px solid var(--line);
border-radius:6px;background:var(--surface);color:var(--ink);box-shadow:4px 4px 0 var(--shadow-color);
font-size:.8125rem;font-weight:500;line-height:1.45;text-align:left;pointer-events:none;z-index:5}
.strip .cell:hover .tip,.strip .cell:focus .tip{display:block}
.cell.edge-start .tip{left:-2px;transform:none}
.cell.edge-end .tip{left:auto;right:-2px;transform:none}
.tip strong{display:block;margin-bottom:3px;font-family:var(--font-mono);font-size:.75rem}
.tip-line{display:block}
.tip-reason{display:block;font-family:var(--font-mono);font-size:.75rem;color:var(--ink-muted)}
@media (prefers-reduced-motion:no-preference){.strip .cell{transition:transform .12s ease,
box-shadow .12s ease}}
.legend{display:flex;flex-wrap:wrap;gap:16px;margin-top:12px;font-size:.8125rem;color:var(--ink-soft)}
.legend .cell{display:inline-block;width:16px;height:16px;vertical-align:-3px;margin-right:6px}
.lat-charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:16px;
margin-top:14px}
.lat-chart{margin:0;padding:10px 12px;border:2px solid var(--line);border-radius:6px;background:var(--surface)}
.lat-chart figcaption{display:flex;flex-wrap:wrap;justify-content:space-between;gap:4px 10px;font-size:.875rem}
.lat-chart svg{display:block;width:100%;height:auto;margin-top:6px}
.lat-rule{stroke:var(--line-soft);stroke-width:1}
.lat-axis{fill:var(--ink-muted);font-family:var(--font-mono);font-size:12px}
.lat-median,.lat-max{fill:none;stroke-linecap:round;stroke-linejoin:round}
.lat-median{stroke-width:2}.lat-max{stroke-width:1.25;opacity:.35}
.lat-v4{stroke:var(--series-1)}.lat-v6{stroke:var(--series-2)}
.lat-fail{stroke:var(--danger-solid);stroke-width:2}
.key{display:inline-block;width:16px;margin-right:6px;border-top:2px solid var(--ink-muted);vertical-align:middle}
.key.v4{border-color:var(--series-1)}.key.v6{border-color:var(--series-2)}.key.max{opacity:.4}
.key.fail{width:2px;height:10px;border:0;background:var(--danger-solid)}
.figures{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:14px 0}
.figure{border:2px solid var(--line);border-radius:6px;padding:10px 14px;background:var(--surface-sunken)}
.figure strong{display:block;font-family:var(--font-display);font-size:1.6rem;line-height:1.2}
ul{margin:0;padding-left:1.2em}
li+li{margin-top:6px}
footer{font-size:.8125rem;color:var(--ink-muted);padding-bottom:24px}
@media (max-width:640px){.strip-row{grid-template-columns:1fr}.cell{height:22px}th,td{padding:8px 4px}}
"""
)


def when(moment):
    stamp = datetime.fromtimestamp(moment, timezone.utc)
    return (
        stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        stamp.strftime("%Y-%m-%d %H:%M UTC"),
        stamp.astimezone(MYT).strftime("%H:%M MYT"),
    )


def stamp(moment):
    iso, text, local = when(moment)
    return f'<time datetime="{iso}">{text}</time> ({local})'


def group_state(outcomes):
    if not outcomes or any(outcome in (None, "missing") for outcome in outcomes):
        return "down" if "failure" in outcomes else "no_data"
    if all(outcome == "success" for outcome in outcomes):
        return "up"
    if all(outcome == "failure" for outcome in outcomes):
        return "down"
    return "degraded"


def model(store, now):
    first, last = store.slot_bounds()
    fresh = last is not None and now - last <= STALE_AFTER
    latest = {series: store.latest_sample(series) for series in config.SERIES}
    series = {}
    for name, sample in latest.items():
        if sample is None or not fresh or sample["slot"] != last:
            series[name] = {"outcome": None, "reason": "no_recent_observation", "slot": None}
            continue
        series[name] = {
            "outcome": sample["outcome"],
            "reason": sample["reason"],
            "slot": sample["slot"],
            "since": store.outcome_since(name, sample["outcome"], sample["slot"]),
        }
    groups = []
    for key, label, targets in config.GROUPS:
        families = {}
        for family in config.FAMILIES:
            members = [series[f"{target}-{family}"] for target in targets]
            state = group_state([member["outcome"] for member in members])
            starts = [member.get("since") for member in members if member.get("since")]
            families[family] = {"state": state, "since": max(starts) if starts else None}
        groups.append({"id": key, "label": label, "targets": targets, "families": families})
    settled_end = (last + config.SLOT_SECONDS) if last is not None else None
    return {
        "now": now,
        "first": first,
        "last": last,
        "fresh": fresh,
        "settled_end": settled_end,
        "series": series,
        "groups": groups,
        "release": store.latest_release(last - DAY) if last is not None else None,
        "hourly": history(store, first, settled_end, HOUR, 24),
        "latency": latency(store, settled_end),
        "daily": history(store, first, settled_end, DAY, 7),
        "window": window_summary(store, now, settled_end),
        "maintenance": [item for item in store.maintenance() if item["end_slot"] >= now - 7 * DAY],
    }


def history(store, first, settled_end, size, count):
    """Per-bucket success, failure and missing counts for each service group and family."""
    if settled_end is None:
        return []
    end = (settled_end // size + (settled_end % size > 0)) * size
    start = end - size * count
    counts, reasons = {}, {}
    for bucket, series, outcome, number in store.outcome_counts(start, end, size):
        counts[(bucket, series, outcome)] = number
    for bucket, series, outcome, reason, number in store.outcome_reasons(start, end, size):
        reasons.setdefault((bucket, series), []).append((outcome, reason, number))
    rows = []
    for key, label, targets in config.GROUPS:
        for family in config.FAMILIES:
            cells = []
            for bucket in range(start, end, size):
                span_start, span_end = max(bucket, first), min(bucket + size, settled_end)
                expected = max(0, (span_end - span_start) // config.SLOT_SECONDS) * len(targets)
                names = [f"{target}-{family}" for target in targets]
                success = sum(counts.get((bucket, name, "success"), 0) for name in names)
                failure = sum(counts.get((bucket, name, "failure"), 0) for name in names)
                missing = max(0, expected - success - failure)
                explained = sorted(
                    (
                        (target, outcome, reason, number)
                        for target, name in zip(targets, names, strict=True)
                        for outcome, reason, number in reasons.get((bucket, name), ())
                    ),
                    key=lambda item: (-item[3], item[0], item[2]),
                )
                recorded_missing = sum(item[3] for item in explained if item[1] == "missing")
                cells.append(
                    {
                        "start": bucket,
                        "end": bucket + size,
                        "partial": bucket + size > settled_end,
                        "expected": expected,
                        "success": success,
                        "failure": failure,
                        "missing": missing,
                        "reasons": explained,
                        "unrecorded": max(0, missing - recorded_missing),
                    }
                )
            rows.append({"group": key, "label": label, "family": family, "cells": cells})
    return rows


def latency(store, settled_end):
    """Five-minute median and slowest successful request times over the last 24 hours."""
    if settled_end is None:
        return None
    end = -(-settled_end // LATENCY_BUCKET) * LATENCY_BUCKET
    start = end - DAY
    count = DAY // LATENCY_BUCKET
    times, failed = {}, {}
    for slot, series, outcome, elapsed in store.elapsed(start, end):
        target, family = series.rsplit("-", 1)
        index = (slot - start) // LATENCY_BUCKET
        if outcome == "success" and elapsed is not None:
            times.setdefault((target, family, index), []).append(elapsed)
        elif outcome == "failure":
            failed.setdefault((target, family), set()).add(index)
    charts = []
    for key, label, targets in config.GROUPS:
        lines = {}
        for family in config.FAMILIES:
            buckets = [
                sorted(
                    value for target in targets for value in times.get((target, family, index), ())
                )
                for index in range(count)
            ]
            every = sorted(value for bucket in buckets for value in bucket)
            lines[family] = {
                "median": [statistics.median(bucket) if bucket else None for bucket in buckets],
                "max": [bucket[-1] if bucket else None for bucket in buckets],
                "failed": sorted(
                    set().union(*(failed.get((target, family), set()) for target in targets))
                ),
                "overall": statistics.median(every) if every else None,
                "samples": len(every),
            }
        charts.append({"id": key, "label": label, "lines": lines})
    return {"start": start, "end": end, "bucket": LATENCY_BUCKET, "charts": charts}


def window_summary(store, now, settled_end):
    windows = store.windows()
    if not windows:
        return None
    active = [item for item in windows if item["start_slot"] <= now < item["end_slot"]]
    upcoming = [item for item in windows if item["start_slot"] > now]
    chosen = active[0] if active else upcoming[0] if upcoming else windows[-1]
    result = {
        "name": chosen["name"],
        "start": chosen["start_slot"],
        "end": chosen["end_slot"],
        "days": (chosen["end_slot"] - chosen["start_slot"]) / DAY,
        "state": "active" if active else "upcoming" if upcoming else "finished",
        "scheduled": (chosen["end_slot"] - chosen["start_slot"]) // config.SLOT_SECONDS,
    }
    if result["state"] == "upcoming" or settled_end is None:
        return result
    end = min(chosen["end_slot"], settled_end)
    settled = max(0, (end - chosen["start_slot"]) // config.SLOT_SECONDS)
    totals = {"success": 0, "failure": 0}
    per_series = {name: 0 for name in config.SERIES}
    for _, series, outcome, number in store.outcome_counts(chosen["start_slot"], end, 10**10):
        if outcome in totals:
            totals[outcome] += number
        if outcome == "success":
            per_series[series] += number
    maintenance = store.maintenance()
    planned = sum(
        len(planned_slots(maintenance, name, chosen["start_slot"], end)) for name in config.SERIES
    )
    result.update(
        {
            "settled": settled,
            "day": min(int((now - chosen["start_slot"]) // DAY) + 1, int(result["days"])),
            "success": totals["success"],
            "failure": totals["failure"],
            "missing": settled * len(config.SERIES) - totals["success"] - totals["failure"],
            "planned": planned,
            "availability": {
                name: round(count * 100 / settled, 3) if settled else None
                for name, count in per_series.items()
            },
        }
    )
    return result


def badge(state):
    label, tone = STATES[state]
    return f'<span class="badge tone-{tone}">{label}</span>'


REASON_LINES = 3


def period(item, size):
    start = datetime.fromtimestamp(item["start"], timezone.utc)
    end = datetime.fromtimestamp(item["end"], timezone.utc)
    if size == HOUR:
        local = f"{start.astimezone(MYT):%H:%M}–{end.astimezone(MYT):%H:%M} MYT"
        text = f"{start:%H:%M}–{end:%H:%M} UTC · {local}"
    else:
        text = f"{start:%d %b %Y} · UTC day"
    return text + (" (so far)" if item["partial"] and item["expected"] else "")


def explanation(item):
    """Lines describing one history cell; shared by the visible tip and the accessible label."""
    if not item["expected"]:
        return ["No checks scheduled yet"], []
    summary = (
        f"{item['expected']:,} checks: {item['success']:,} successful, "
        f"{item['failure']:,} failed, {item['missing']:,} missing"
    )
    details = [
        f"{target} {'failed' if outcome == 'failure' else 'missing'}: {reason} ×{number:,}"
        for target, outcome, reason, number in item["reasons"]
    ]
    if item["unrecorded"]:
        details.append(f"no observation recorded ×{item['unrecorded']:,}")
    if len(details) > REASON_LINES:
        details = details[:REASON_LINES] + [f"+{len(details) - REASON_LINES} more"]
    return [summary], details


def strip(row, size):
    cells = []
    count = len(row["cells"])
    for index, item in enumerate(row["cells"]):
        if not item["expected"]:
            tone = "empty"
        elif item["failure"]:
            tone = "danger"
        elif item["missing"]:
            tone = "missing"
        else:
            tone = "good"
        edge = " edge-start" if index < count / 4 else " edge-end" if index >= count * 3 / 4 else ""
        heading = period(item, size)
        lines, details = explanation(item)
        label = ". ".join([heading, *lines, *details])
        tip = (
            f"<strong>{escape(heading)}</strong>"
            + "".join(f"<span class=tip-line>{escape(line)}</span>" for line in lines)
            + "".join(f"<span class=tip-reason>{escape(line)}</span>" for line in details)
        )
        cells.append(
            f'<span class="cell {tone}{edge}" tabindex="0" role="img" aria-label="{escape(label)}">'
            f'<span class="tip" aria-hidden="true">{tip}</span></span>'
        )
    label = f"{escape(row['label'])} <span class=meta>{FAMILY_LABELS[row['family']]}</span>"
    return (
        f'<div class="strip-row"><div>{label}</div><div class="strip">{"".join(cells)}</div></div>'
    )


def milliseconds(value):
    return f"{value / 1000:.1f} s" if value >= 1000 else f"{value:.0f} ms"


def axis_ceiling(value):
    """Round the slowest time up to 1, 2 or 5 times a power of ten."""
    if value <= 0:
        return 100
    power = 10 ** math.floor(math.log10(value))
    return next(step * power for step in (1, 2, 5, 10) if value <= step * power)


def trace(values, x, y):
    """SVG path data that breaks at missing buckets instead of bridging them."""
    parts, run = [], []
    for index, value in enumerate([*values, None]):
        if value is not None:
            run.append(f"{x(index):.1f},{y(value):.1f}")
        elif run:
            # A lone bucket still shows as a dot through the round line cap.
            parts.append("M" + " L".join(run if len(run) > 1 else run * 2))
            run = []
    return " ".join(parts)


def latency_chart(chart, data):
    width, height, left, right, top, bottom = 360, 172, 56, 12, 10, 26
    count = DAY // data["bucket"]
    plot_w, plot_h = width - left - right, height - top - bottom
    lines = chart["lines"]
    slowest = max(
        (value for line in lines.values() for value in line["max"] if value is not None),
        default=None,
    )
    ceiling = axis_ceiling(slowest or 0)

    def x(index):
        return left + (index + 0.5) * plot_w / count

    def y(value):
        return top + plot_h - value / ceiling * plot_h

    parts = [
        f'<line class=lat-rule x1="{left}" x2="{width - right}" y1="{y(value):.1f}" '
        f'y2="{y(value):.1f}"/><text class=lat-axis x="{left - 6}" y="{y(value) + 3.5:.1f}" '
        f"text-anchor=end>{milliseconds(value)}</text>"
        for value in (0, ceiling / 2, ceiling)
    ]
    step = 6 * HOUR
    for moment in range(-(-data["start"] // step) * step, data["end"] + 1, step):
        position = left + (moment - data["start"]) / DAY * plot_w
        anchor = "start" if position < left + 20 else "end" if position > width - 30 else "middle"
        parts.append(
            f'<text class=lat-axis x="{position:.1f}" y="{height - 6}" text-anchor={anchor}>'
            f"{datetime.fromtimestamp(moment, timezone.utc):%H:%M}</text>"
        )
    for kind in ("max", "median"):
        for family in config.FAMILIES:
            path = trace(lines[family][kind], x, y)
            if path:
                parts.append(f'<path class="lat-{kind} lat-{family}" d="{path}"/>')
    for family in config.FAMILIES:
        failures = lines[family]["failed"]
        if failures:
            marks = "".join(
                f'<line class=lat-fail x1="{x(index):.1f}" x2="{x(index):.1f}" '
                f'y1="{top + plot_h:.1f}" y2="{top + plot_h - 8:.1f}"/>'
                for index in failures
            )
            parts.append(
                f"<g><title>{FAMILY_LABELS[family]}: {len(failures)} five-minute "
                f"period{'s' if len(failures) != 1 else ''} with a failed check</title>{marks}</g>"
            )
    summary = " · ".join(
        f"{FAMILY_LABELS[family]} "
        + ("no successful checks" if line["overall"] is None else milliseconds(line["overall"]))
        for family, line in lines.items()
    )
    failures = sum(len(line["failed"]) for line in lines.values())
    description = (
        f"Median request time over 24 hours: {summary}. Slowest check {milliseconds(slowest)}. "
        f"{failures} five-minute period{'s' if failures != 1 else ''} with a failed check."
        if slowest is not None
        else f"No successful checks recorded in the last 24 hours. {failures} five-minute "
        f"period{'s' if failures != 1 else ''} with a failed check."
    )
    ident = f"lat-{chart['id']}"
    return (
        f"<figure class=lat-chart><figcaption><strong>{escape(chart['label'])}</strong>"
        f"<span class=meta>Median {summary}</span></figcaption>"
        f'<svg viewBox="0 0 {width} {height}" role=img aria-labelledby="{ident}-t {ident}-d">'
        f"<title id={ident}-t>{escape(chart['label'])} response time</title>"
        f"<desc id={ident}-d>{escape(description)}</desc>{''.join(parts)}</svg></figure>"
    )


def latency_html(data):
    if data is None:
        return ""
    charts = "".join(latency_chart(chart, data) for chart in data["charts"])
    return (
        "<section class=card aria-labelledby=latency><h2 id=latency>Response time, last 24 hours"
        "</h2><p class=meta>Full request time of each successful check, from name lookup "
        "through TLS to the response, on a fresh connection. Lines show the five-minute median; "
        "the faint line is the slowest check in those five minutes. Gaps have no successful "
        f"check.</p><div class=lat-charts>{charts}</div>"
        '<p class=legend><span><span class="key v4"></span>IPv4 median</span>'
        '<span><span class="key v6"></span>IPv6 median</span>'
        '<span><span class="key max"></span>Slowest check</span>'
        '<span><span class="key fail"></span>Failed check</span></p></section>'
    )


def render_html(data, fonts):
    faces = "".join(
        f"@font-face{{font-family:'{family}';font-style:normal;font-display:swap;"
        f"font-weight:{weight};src:url('/fonts/{name}') format('woff2')}}"
        for family, name, weight in FONTS
        if name in fonts
    )
    if data["last"] is None:
        freshness = "<p class=notice>No observation has been recorded yet.</p>"
    else:
        freshness = (
            f"<p class=notice>Last observation {stamp(data['last'])}. If this time is more than "
            "3 minutes old, the status collector itself is not reporting. That does not mean "
            "the mirror is down.</p>"
        )
    rows = []
    for group in data["groups"]:
        cells = []
        for family in config.FAMILIES:
            item = group["families"][family]
            since = (
                f'<span class="since">since {stamp(item["since"])}</span>'
                if item["since"] and item["state"] != "no_data"
                else ""
            )
            cells.append(f"<td>{badge(item['state'])}{since}</td>")
        rows.append(f"<tr><th scope=row>{escape(group['label'])}</th>{''.join(cells)}</tr>")
    detail = "".join(
        f"<tr><td class=mono>{escape(name)}</td><td>{escape(item['outcome'] or 'none')}</td>"
        f"<td class=mono>{escape(item['reason'])}</td></tr>"
        for name, item in data["series"].items()
    )
    release = data["release"]
    release_text = (
        f"<p class=meta>The mirror reports release <span class=mono>{escape(release['version'])}"
        f"</span> · commit <span class=mono>{escape(release['commit'][:12])}</span>.</p>"
        if release
        else ""
    )
    hourly = "".join(strip(row, HOUR) for row in data["hourly"])
    daily = "".join(strip(row, DAY) for row in data["daily"])
    legend = (
        '<p class=legend><span><span class="cell good"></span>All checks succeeded</span>'
        '<span><span class="cell danger"></span>At least one failure</span>'
        '<span><span class="cell missing"></span>Observations missing</span>'
        '<span><span class="cell empty"></span>Not yet scheduled</span></p>'
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="refresh" content="60"><meta name="robots" content="noindex">'
        "<title>SUDO status</title>"
        f"<style>{faces}{STYLE}</style></head><body><main class=page>"
        "<header class=masthead><p class=eyebrow>Independent status</p>"
        "<h1>SUDO mirror status</h1>"
        '<p class=lede>External HTTPS checks of <a href="https://sudo.kevin.moe/">sudo.kevin.moe</a> '
        "run every 60 seconds over IPv4 and IPv6 from a host outside the mirror's own web "
        f"server.</p>{freshness}</header>"
        "<section class=card aria-labelledby=current><h2 id=current>Current state</h2>"
        "<table><thead><tr><th scope=col>Service</th><th scope=col>IPv4</th>"
        f"<th scope=col>IPv6</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
        f"{release_text}<details><summary>Individual checks</summary><table><thead><tr>"
        "<th scope=col>Check</th><th scope=col>Outcome</th><th scope=col>Reason</th></tr></thead>"
        f"<tbody>{detail}</tbody></table></details></section>"
        "<section class=card aria-labelledby=day><h2 id=day>Last 24 hours</h2>"
        f"{hourly or '<p>No history yet.</p>'}{legend}</section>"
        f"{latency_html(data['latency'])}"
        "<section class=card aria-labelledby=week><h2 id=week>Last 7 days</h2>"
        f"{daily or '<p>No history yet.</p>'}{legend}</section>"
        f"{window_html(data['window'])}{maintenance_html(data['maintenance'], data['now'])}"
        "<section class=card aria-labelledby=method><h2 id=method>How this is measured</h2><ul>"
        "<li>Every UTC minute, each check runs once over IPv4 and once over IPv6: application "
        "readiness, the version API, one Ubuntu APT index (HEAD) and the current Debian 13 DVD "
        "image (HEAD). TLS certificates are verified and redirects are not followed.</li>"
        "<li>A failure is counted against the mirror only when the collector could reach "
        "independent reference sites over the same IP version in the same minute. Otherwise "
        "the minute is recorded as missing.</li>"
        "<li>Missing observations are never counted as successes. Availability is reported as "
        "successful checks divided by all scheduled checks.</li>"
        "<li>This is a best-effort student project. It is not a service-level agreement and "
        "does not claim high availability.</li></ul></section>"
        f"<footer>Collector {escape(VERSION)} · protocol "
        f"<span class=mono>{escape(config.protocol_hash()[:12])}</span> · "
        '<a href="/status.json">status.json</a> · '
        '<a href="https://sudo.kevin.moe/alerts/">Mirror alerts</a></footer>'
        "</main></body></html>"
    )


def window_html(window):
    if window is None:
        return ""
    name = escape(window["name"])
    period = f"{stamp(window['start'])} to {stamp(window['end'])}"
    if window["state"] == "upcoming":
        body = f"<p>The <strong>{name}</strong> window starts {stamp(window['start'])}.</p>"
    else:
        heading = (
            f"Day {window['day']} of {window['days']:g}"
            if window["state"] == "active"
            else "Finished"
        )
        figures = "".join(
            f'<div class="figure"><strong>{value:,}</strong>{label}</div>'
            for label, value in (
                ("checks scheduled so far", window["settled"] * len(config.SERIES)),
                ("successful", window["success"]),
                ("failed", window["failure"]),
                ("missing", window["missing"]),
                ("in planned maintenance", window["planned"]),
            )
        )
        availability = "".join(
            f"<tr><td class=mono>{escape(series)}</td><td>"
            f"{'—' if value is None else f'{value:.3f}%'}</td></tr>"
            for series, value in window["availability"].items()
        )
        body = (
            f"<p><strong>{name}</strong>: {heading}. {period}.</p><div class=figures>{figures}"
            "</div><table><thead><tr><th scope=col>Check</th><th scope=col>Successful ÷ "
            f"scheduled so far</th></tr></thead><tbody>{availability}</tbody></table>"
        )
    return (
        "<section class=card aria-labelledby=window><h2 id=window>Observation window</h2>"
        f"{body}<p class=meta>{window['scheduled']:,} scheduled minutes per check in total.</p>"
        "</section>"
    )


def maintenance_html(items, now):
    if not items:
        listing = "<p>No planned maintenance is registered.</p>"
    else:
        listing = (
            "<ul>"
            + "".join(
                f"<li>{stamp(item['start_slot'])} to {stamp(item['end_slot'])}: "
                f"{escape(item['reason'])} <span class=meta>Scope: {escape(item['scope'])}"
                f"{' · upcoming' if item['start_slot'] > now else ''}</span></li>"
                for item in items
            )
            + "</ul>"
        )
    return (
        "<section class=card aria-labelledby=maintenance><h2 id=maintenance>"
        f"Planned maintenance</h2>{listing}<p class=meta>Maintenance must be registered before "
        "it starts. Checks still run during maintenance and keep their real results.</p></section>"
    )


def render_json(data):
    def iso(moment):
        return when(moment)[0] if moment is not None else None

    window = data["window"]
    return {
        "format": 1,
        "origin": f"https://{config.ORIGIN_HOST}",
        "collector_version": VERSION,
        "protocol_hash": config.protocol_hash(),
        "last_observation_utc": iso(data["last"]),
        "fresh": data["fresh"],
        "groups": [
            {
                "id": group["id"],
                "label": group["label"],
                "families": {
                    family: {"state": item["state"], "since_utc": iso(item["since"])}
                    for family, item in group["families"].items()
                },
            }
            for group in data["groups"]
        ],
        "checks": {
            name: {
                "outcome": item["outcome"],
                "reason": item["reason"],
                "slot_utc": iso(item["slot"]),
            }
            for name, item in data["series"].items()
        },
        "release": data["release"],
        "window": None
        if window is None
        else {
            **{key: value for key, value in window.items() if key not in ("start", "end")},
            "start_utc": iso(window["start"]),
            "end_utc": iso(window["end"]),
        },
        "maintenance": [
            {
                "start_utc": iso(item["start_slot"]),
                "end_utc": iso(item["end_slot"]),
                "scope": item["scope"],
                "reason": item["reason"],
            }
            for item in data["maintenance"]
        ],
    }


def write(path, text):
    temporary = path.with_name("." + path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    if os.name == "posix":
        os.chmod(temporary, 0o644)
    os.replace(temporary, path)


def render(store, public_dir, now):
    public_dir = Path(public_dir)
    public_dir.mkdir(parents=True, exist_ok=True)
    fonts = {path.name for path in (public_dir / "fonts").glob("*.woff2")}
    data = model(store, now)
    write(public_dir / "index.html", render_html(data, fonts))
    write(
        public_dir / "status.json",
        json.dumps(render_json(data), indent=2, sort_keys=True, allow_nan=False) + "\n",
    )
    return data
