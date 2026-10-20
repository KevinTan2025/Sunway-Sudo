"""Minute-aligned observation loop with explicit missing-sample classification."""

from concurrent.futures import ThreadPoolExecutor
import socket
import subprocess
from threading import Event, Lock
import time
import uuid

from . import VERSION, checks, config


def slot_of(moment):
    return int(moment // config.SLOT_SECONDS) * config.SLOT_SECONDS


def next_slot(moment):
    current = slot_of(moment)
    return current if current == moment else current + config.SLOT_SECONDS


def ntp_synchronized():
    try:
        result = subprocess.run(
            ["timedatectl", "show", "--property=NTPSynchronized", "--value"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return {"yes": True, "no": False}.get(result.stdout.strip())


def classify(verdict, control_ok):
    """Attribute a failed condition to SUDO only when the collector's own network worked."""
    if verdict.ok:
        return "success", verdict.reason, None
    if control_ok:
        return "failure", verdict.reason, None
    return "missing", "collector_network", verdict.reason


class IsoLocator:
    """Track the revision-specific URL of the frozen ISO release from the public status API."""

    def __init__(self, requester, host=config.ORIGIN_HOST):
        self.requester = requester
        self.host = host
        self.path = None
        self.size = None
        self.resolved_at = None
        self.stale = True
        self.changes = []
        self.lock = Lock()

    def current(self, now):
        """Called once per slot, before either family's image request, so both use one URL."""
        with self.lock:
            if (
                self.stale
                or self.resolved_at is None
                or now - self.resolved_at >= config.ISO_REFRESH_SECONDS
            ):
                self.refresh(now)
            return self.path, self.size

    def refresh(self, now):
        for family in config.FAMILIES:
            reply = self.requester.request(
                self.host, "GET", "/api/v1/status", family, body_limit=config.STATUS_BODY_LIMIT
            )
            try:
                path, size = checks.iso_location(checks.json_document(reply))
            except ValueError:
                continue
            if (path, size) != (self.path, self.size):
                self.changes.append((now, path, size))
            self.path, self.size, self.resolved_at, self.stale = path, size, now, False
            return

    def mark_stale(self):
        with self.lock:
            self.stale = True

    def drain(self):
        with self.lock:
            changes, self.changes = self.changes, []
        return changes


class Collector:
    def __init__(
        self,
        store,
        requester,
        *,
        host=config.ORIGIN_HOST,
        clock=time.time,
        clock_state=ntp_synchronized,
        after_slot=None,
        run_id=None,
    ):
        self.store = store
        self.requester = requester
        self.host = host
        self.clock = clock
        self.clock_state = clock_state
        self.after_slot = after_slot
        self.run_id = run_id or uuid.uuid4().hex
        self.locator = IsoLocator(requester, host)
        self.synchronized = None
        self.clock_checked = None
        self.last_slot = None

    def control(self, family):
        reason = "no_control_target"
        for target in config.CONTROL_HOSTS:
            reply = self.requester.request(target, "HEAD", "/", family)
            if reply.reason is None and reply.status is not None:
                return {"family": family, "outcome": "ok", "target": target, "reason": "reachable"}
            reason = reply.reason or "no_http_response"
        return {"family": family, "outcome": "failed", "target": None, "reason": reason}

    def target(self, name, family, location):
        method, path = config.TARGETS[name]
        size = None
        if name == "iso":
            path, size = location.result()
            if path is None:
                return checks.Verdict(False, "iso_url_unresolved"), None, None
        limit = config.JSON_BODY_LIMIT if method == "GET" else 0
        reply = self.requester.request(self.host, method, path, family, body_limit=limit)
        if name == "readyz":
            verdict = checks.readyz(reply)
        elif name == "version":
            verdict = checks.version(reply)
        elif name == "apt":
            verdict = checks.apt(reply)
        else:
            verdict = checks.iso(reply, size)
            if reply.status == 404:
                self.locator.mark_stale()
        return verdict, reply, path

    def observe(self, slot, started):
        offset_ms = round((started - slot) * 1000)
        workers = len(config.SERIES) + len(config.FAMILIES) + 1
        with ThreadPoolExecutor(max_workers=workers) as pool:
            # Submitted first so it always has a worker while the image requests wait for it.
            location = pool.submit(self.locator.current, slot)
            pending_controls = {
                family: pool.submit(self.control, family) for family in config.FAMILIES
            }
            pending = {
                (name, family): pool.submit(self.target, name, family, location)
                for name in config.TARGETS
                for family in config.FAMILIES
            }
            controls = {family: future.result() for family, future in pending_controls.items()}
            results = {key: future.result() for key, future in pending.items()}
        recorded = int(self.clock())
        samples = []
        for (name, family), (verdict, reply, path) in results.items():
            outcome, reason, detail = classify(verdict, controls[family]["outcome"] == "ok")
            samples.append(
                {
                    "slot": slot,
                    "series": f"{name}-{family}",
                    "outcome": outcome,
                    "reason": reason,
                    "detail": detail,
                    "http_status": reply.status if reply else None,
                    "elapsed_ms": reply.elapsed_ms if reply else None,
                    "start_offset_ms": offset_ms,
                    "address": reply.address if reply else None,
                    "target_path": path,
                    "version": verdict.version,
                    "commit_sha": verdict.commit,
                    "clock_synchronized": None
                    if self.synchronized is None
                    else int(self.synchronized),
                    "run_id": self.run_id,
                    "recorded_at": recorded,
                }
            )
        return samples, list(controls.values())

    def missing(self, slot, reason):
        return [
            {
                "slot": slot,
                "series": series,
                "outcome": "missing",
                "reason": reason,
                "clock_synchronized": None if self.synchronized is None else int(self.synchronized),
                "run_id": self.run_id,
                "recorded_at": int(self.clock()),
            }
            for series in config.SERIES
        ]

    def check_clock(self, now):
        if self.clock_checked is not None and now - self.clock_checked < config.CLOCK_CHECK_SECONDS:
            return
        state = self.clock_state()
        if state != self.synchronized or self.clock_checked is None:
            label = {True: "synchronized", False: "unsynchronized", None: "unknown"}[state]
            self.store.add_event(int(now), "clock_" + label, None, self.run_id)
        self.synchronized, self.clock_checked = state, now

    def step(self, now):
        """Observe the slot containing ``now``; record late or skipped slots as missing."""
        current = slot_of(now)
        if self.last_slot is not None and current <= self.last_slot:
            return None
        if self.last_slot is not None:
            for skipped in range(
                self.last_slot + config.SLOT_SECONDS, current, config.SLOT_SECONDS
            ):
                self.store.write_slot(self.run_id, skipped, self.missing(skipped, "collector_late"))
        self.last_slot = current
        self.check_clock(now)
        if now - current > config.START_TOLERANCE_SECONDS:
            samples, controls = self.missing(current, "collector_late"), []
        else:
            try:
                samples, controls = self.observe(current, now)
            except Exception as error:
                self.store.add_event(
                    int(self.clock()), "observation_failed", type(error).__name__, self.run_id
                )
                samples, controls = self.missing(current, "collector_error"), []
        self.store.write_slot(self.run_id, current, samples, controls)
        for at, path, size in self.locator.drain():
            self.store.add_event(int(at), "iso_location", f"{path} {size}", self.run_id)
        if self.after_slot is not None:
            try:
                self.after_slot(current, samples)
            except Exception as error:
                self.store.add_event(
                    int(self.clock()), "after_slot_failed", type(error).__name__, self.run_id
                )
        return current

    def run(self, stop=None, wait=None):
        stop = stop or Event()
        wait = wait or stop.wait
        started = self.clock()
        self.store.start_run(
            self.run_id, int(started), VERSION, config.protocol_hash(), socket.gethostname()
        )
        self.store.add_event(int(started), "collector_started", VERSION, self.run_id)
        while not stop.is_set():
            target = next_slot(self.clock())
            if self.last_slot is not None and target <= self.last_slot:
                target = self.last_slot + config.SLOT_SECONDS
            while not stop.is_set() and (remaining := target - self.clock()) > 0:
                wait(min(remaining, 1.0))
            if stop.is_set():
                break
            self.step(self.clock())
        self.store.add_event(int(self.clock()), "collector_stopped", None, self.run_id)
