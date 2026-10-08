"""Bounded private monitoring readiness; standard library, no credentials or service changes."""

from __future__ import annotations

import http.client
import json
import queue
import threading
import time
import urllib.error
import urllib.request

ENDPOINTS = (
    ("prometheus", "http://127.0.0.1:9090/-/ready", False),
    ("node-exporter", "http://127.0.0.1:9100/metrics", False),
    ("grafana", "http://127.0.0.1:3000/api/health", True),
)
MAX_BODY_BYTES = 1024 * 1024
REASONS = {
    "ready",
    "not_observed",
    "request_in_progress",
    "http_status_invalid",
    "empty_response",
    "response_too_large",
    "invalid_grafana_json",
    "grafana_database_not_ready",
    "request_timeout",
    "connection_refused",
    "connection_reset",
    "http_protocol_error",
    "transport_error",
    "probe_error",
}


def safe_summary(value):
    """Allow only this helper's fixed failure schema across the recovery boundary."""
    labels = {name for name, _, _ in ENDPOINTS}
    if (
        isinstance(value, dict)
        and value.get("result") == "failed"
        and value.get("reason") == "readiness_internal_error"
    ):
        return {"result": "failed", "reason": "readiness_internal_error"}
    if (
        not isinstance(value, dict)
        or value.get("result") != "failed"
        or value.get("reason") != "deadline_exhausted"
        or type(value.get("deadline_seconds")) is not int
        or value["deadline_seconds"] != 180
    ):
        return {}
    attempts, last = value.get("attempts"), value.get("last")
    ready, pending = value.get("ready"), value.get("pending")
    if (
        not isinstance(attempts, dict)
        or set(attempts) != labels
        or not all(type(count) is int and 0 <= count <= 1000 for count in attempts.values())
    ):
        return {}
    if not isinstance(last, dict) or set(last) != labels:
        return {}
    if (
        not isinstance(ready, list)
        or not isinstance(pending, list)
        or not pending
        or not all(isinstance(label, str) for label in ready + pending)
        or len(ready + pending) != len(labels)
        or set(ready + pending) != labels
    ):
        return {}
    selected = {}
    for name, detail in last.items():
        if (
            not isinstance(detail, dict)
            or not isinstance(detail.get("reason"), str)
            or detail["reason"] not in REASONS
        ):
            return {}
        row = {"reason": detail["reason"]}
        if type(detail.get("http_status")) is int and 100 <= detail["http_status"] <= 599:
            row["http_status"] = detail["http_status"]
        if type(detail.get("errno")) is int and 0 <= detail["errno"] <= 65535:
            row["errno"] = detail["errno"]
        if name in ready and row != {"reason": "ready", "http_status": 200}:
            return {}
        if name in pending and row["reason"] == "ready":
            return {}
        selected[name] = row
    return {
        "result": "failed",
        "reason": "deadline_exhausted",
        "deadline_seconds": 180,
        "attempts": attempts.copy(),
        "last": selected,
        "ready": ready.copy(),
        "pending": pending.copy(),
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check_endpoint(url, grafana, timeout):
    """Return fixed diagnostic fields only; never return a response body or exception text."""
    headers = {"Host": "localhost:3000"} if grafana else {}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(urllib.request.Request(url, headers=headers), timeout=timeout) as response:
            status = response.status
            if status != 200:
                return False, {"http_status": status, "reason": "http_status_invalid"}
            content = response.read(MAX_BODY_BYTES + 1)
            if not content:
                return False, {"http_status": status, "reason": "empty_response"}
            if len(content) > MAX_BODY_BYTES:
                return False, {"http_status": status, "reason": "response_too_large"}
            if grafana:
                try:
                    body = json.loads(content)
                except (ValueError, UnicodeError):
                    return False, {"http_status": status, "reason": "invalid_grafana_json"}
                if not isinstance(body, dict) or body.get("database") != "ok":
                    return False, {"http_status": status, "reason": "grafana_database_not_ready"}
            return True, {"http_status": status, "reason": "ready"}
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        return False, {"http_status": status, "reason": "http_status_invalid"}
    except urllib.error.URLError as error:
        cause = error.reason
    except (OSError, http.client.HTTPException) as error:
        cause = error
    reason = "transport_error"
    if isinstance(cause, TimeoutError):
        reason = "request_timeout"
    elif isinstance(cause, ConnectionRefusedError):
        reason = "connection_refused"
    elif isinstance(cause, ConnectionResetError):
        reason = "connection_reset"
    elif isinstance(cause, http.client.HTTPException):
        reason = "http_protocol_error"
    result = {"reason": reason}
    code = getattr(cause, "errno", None)
    if type(code) is int and 0 <= code <= 65535:
        result["errno"] = code
    return False, result


def wait_ready(*, timeout=180, interval=2, request_timeout=3):
    """Require three healthy responses in one round within one monotonic deadline.

    Three daemon workers bound concurrency and prevent a slow/trickling HTTP
    response from extending the coordinator's deadline. The CLI exits on
    failure; workers never restart services or publish output themselves.
    """
    if timeout <= 0 or interval <= 0 or request_timeout <= 0:
        raise ValueError("readiness_budgets_must_be_positive")
    started = time.monotonic()
    deadline = started + timeout
    stop = threading.Event()
    events = queue.Queue()
    attempts = {name: 0 for name, _, _ in ENDPOINTS}
    pending = set(attempts)
    last = {name: {"reason": "not_observed"} for name in attempts}
    commands = {name: queue.Queue(maxsize=1) for name in attempts}

    def observe(name, url, grafana):
        while not stop.is_set():
            round_id = commands[name].get()
            if round_id is None or stop.is_set():
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            events.put((round_id, name, "attempt", None, time.monotonic()))
            try:
                ready, detail = check_endpoint(url, grafana, min(request_timeout, remaining))
            except Exception:
                ready, detail = False, {"reason": "probe_error"}
            finished = time.monotonic()
            events.put((round_id, name, ready, detail, finished))

    try:
        for endpoint in ENDPOINTS:
            threading.Thread(target=observe, args=endpoint, daemon=True).start()
        round_id = 0
        while time.monotonic() < deadline:
            round_id += 1
            pending = set(attempts)
            last = {name: {"reason": "not_observed"} for name in attempts}
            completed = set()
            for channel in commands.values():
                channel.put_nowait(round_id)
            while len(completed) < len(attempts):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    observed_round, name, result, detail, observed = events.get(timeout=remaining)
                except queue.Empty:
                    break
                if observed_round != round_id or observed > deadline:
                    continue
                if result == "attempt":
                    attempts[name] += 1
                    last[name] = {"reason": "request_in_progress"}
                else:
                    last[name] = detail
                    completed.add(name)
                    if result is True:
                        pending.discard(name)
            if not pending or len(completed) < len(attempts):
                break
            stop.wait(min(interval, max(0, deadline - time.monotonic())))
        # A response received after the deadline cannot turn a failed check green.
        return {
            "result": "failed" if pending else "passed",
            "reason": "deadline_exhausted" if pending else "all_endpoints_ready",
            "deadline_seconds": timeout,
            "attempts": attempts,
            "last": last,
            "ready": [name for name in attempts if name not in pending],
            "pending": [name for name in attempts if name in pending],
        }
    finally:
        stop.set()
        for channel in commands.values():
            try:
                channel.put_nowait(None)
            except queue.Full:
                pass


def main():
    try:
        result = wait_ready()
    except Exception:
        result = {"result": "failed", "reason": "readiness_internal_error"}
    # The bootstrap wrapper captures this fixed summary; no body, URL, command,
    # exception string or authentication material is included.
    print("SUDO_OBSERVABILITY_READINESS " + json.dumps(result, separators=(",", ":")))
    return 0 if result["result"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
