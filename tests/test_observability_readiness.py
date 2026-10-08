"""Actual HTTP readiness, same-round health, bounded workers and secret-free evidence."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sys
import threading
from types import SimpleNamespace
import urllib.error

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
import observability_readiness as readiness


@contextmanager
def server(responses):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Host"), self.headers.get("Authorization")))
            status, body = responses(self.path, sum(row[0] == self.path for row in seen))
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/never-follow")
            self.send_header("Content-Length", str(10000 if callable(body) else len(body)))
            self.end_headers()
            try:
                if callable(body):
                    body(self.wfile)
                else:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *_):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_port, seen
    finally:
        httpd.shutdown()
        thread.join(5)
        httpd.server_close()


def endpoints(port):
    return tuple(
        (name, f"http://127.0.0.1:{port}/{name}", name == "grafana")
        for name in ("prometheus", "node-exporter", "grafana")
    )


def test_actual_delayed_grafana_requires_same_round_real_http(monkeypatch):
    def responses(path, count):
        if path == "/grafana":
            return (503, b"private-secret") if count < 3 else (200, b'{"database":"ok"}')
        return 200, b"ready"

    with server(responses) as (port, seen):
        monkeypatch.setattr(readiness, "ENDPOINTS", endpoints(port))
        result = readiness.wait_ready(timeout=5, interval=0.01)
    assert result["result"] == "passed"
    assert result["attempts"] == {"prometheus": 3, "node-exporter": 3, "grafana": 3}
    assert all(
        host == "localhost:3000" and auth is None for path, host, auth in seen if path == "/grafana"
    )
    assert "private-secret" not in json.dumps(result)


def test_early_ready_endpoint_must_be_rechecked_after_later_failure(monkeypatch):
    counts = {name: 0 for name, _, _ in readiness.ENDPOINTS}

    def probe(url, grafana, budget):
        name = "grafana" if grafana else ("prometheus" if ":9090/" in url else "node-exporter")
        counts[name] += 1
        healthy = not (
            (name == "grafana" and counts[name] == 1)
            or (name == "prometheus" and counts[name] == 2)
        )
        return healthy, {
            "http_status": 200 if healthy else 503,
            "reason": "ready" if healthy else "http_status_invalid",
        }

    monkeypatch.setattr(readiness, "check_endpoint", probe)
    result = readiness.wait_ready(timeout=5, interval=0.01)
    assert result["result"] == "passed"
    assert counts == result["attempts"] == {name: 3 for name in counts}


def test_permanent_connection_refusal_does_not_short_circuit_other_endpoints(monkeypatch):
    # Inject the OS refusal deterministically while the other two endpoints
    # use real HTTP. Closed-port timing differs across host firewall stacks.
    build_opener = readiness.urllib.request.build_opener

    def selective_opener(*handlers):
        opener = build_opener(*handlers)

        def opened(request, **kwargs):
            if request.full_url.endswith("/ready"):
                raise urllib.error.URLError(ConnectionRefusedError(111, "private-secret"))
            return opener.open(request, **kwargs)

        return SimpleNamespace(open=opened)

    monkeypatch.setattr(readiness.urllib.request, "build_opener", selective_opener)
    with (
        socket.socket() as closed,
        server(
            lambda path, count: (200, b'{"database":"ok"}' if path == "/grafana" else b"ready")
        ) as (port, _),
    ):
        closed.bind(("127.0.0.1", 0))  # Bound, deliberately never listening.
        configured = list(endpoints(port))
        configured[0] = ("prometheus", f"http://127.0.0.1:{closed.getsockname()[1]}/ready", False)
        monkeypatch.setattr(readiness, "ENDPOINTS", tuple(configured))
        result = readiness.wait_ready(timeout=1, interval=0.05)
    assert result["result"] == "failed" and result["reason"] == "deadline_exhausted"
    assert all(count > 0 for count in result["attempts"].values())
    healthy, detail = readiness.check_endpoint(configured[0][1], False, 1)
    assert healthy is False and detail == {"reason": "connection_refused", "errno": 111}
    assert "prometheus" in result["pending"]


@pytest.mark.parametrize(
    "body, reason",
    [
        (b"", "empty_response"),
        (b"private-secret", "invalid_grafana_json"),
        (b'{"database":"failed","private":"secret"}', "grafana_database_not_ready"),
        (b"[]", "grafana_database_not_ready"),
        (b"x" * (readiness.MAX_BODY_BYTES + 1), "response_too_large"),
    ],
    ids=["empty", "invalid-json", "database-failed", "not-an-object", "oversized"],
)
def test_invalid_grafana_health_is_fatal_without_exporting_body(body, reason):
    with server(lambda path, count: (200, body)) as (port, _):
        healthy, detail = readiness.check_endpoint(f"http://127.0.0.1:{port}/grafana", True, 2)
    assert healthy is False
    assert detail == {"http_status": 200, "reason": reason}
    assert "private" not in json.dumps(detail)


def test_http_probe_never_uses_proxy_or_follows_redirects(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    with server(lambda path, count: (302, b"private-secret")) as (port, seen):
        healthy, detail = readiness.check_endpoint(f"http://127.0.0.1:{port}/redirect", False, 2)
    assert healthy is False and detail == {"http_status": 302, "reason": "http_status_invalid"}
    assert [path for path, _, _ in seen] == ["/redirect"]


def test_common_deadline_returns_despite_stalled_probe_and_rejects_late_success(monkeypatch):
    release = threading.Event()
    entered = threading.Barrier(3)
    budgets = []
    result = []

    def stalled_probe(url, grafana, budget):
        budgets.append(budget)
        entered.wait(timeout=2)
        release.wait(timeout=5)
        return True, {"http_status": 200, "reason": "ready"}

    monkeypatch.setattr(readiness, "check_endpoint", stalled_probe)
    coordinator = threading.Thread(
        target=lambda: result.append(
            readiness.wait_ready(timeout=0.25, interval=0.01, request_timeout=3)
        )
    )
    try:
        coordinator.start()
        coordinator.join(2)
        assert not coordinator.is_alive(), (
            "Blocked HTTP workers cannot extend the global wall deadline"
        )
        assert result[0]["result"] == "failed" and result[0]["ready"] == []
        assert len(budgets) == 3 and all(0 < budget <= 0.25 for budget in budgets)
        assert result[0]["attempts"] == {name: 1 for name, _, _ in readiness.ENDPOINTS}
        before = json.dumps(result[0], sort_keys=True)
    finally:
        release.set()
        coordinator.join(5)
    assert json.dumps(result[0], sort_keys=True) == before


def test_three_persistent_workers_are_reused_and_request_budgets_shrink(monkeypatch):
    barrier = threading.Barrier(3)
    lock = threading.Lock()
    identities = set()
    budgets = []
    calls = {}
    active = peak = 0

    def probe(url, grafana, budget):
        nonlocal active, peak
        with lock:
            identities.add(threading.get_ident())
            active += 1
            peak = max(peak, active)
            budgets.append(budget)
            calls[url] = calls.get(url, 0) + 1
            attempt = calls[url]
        barrier.wait(timeout=2)
        with lock:
            active -= 1
        healthy = attempt == 4
        return healthy, {
            "http_status": 200 if healthy else 503,
            "reason": "ready" if healthy else "http_status_invalid",
        }

    monkeypatch.setattr(readiness, "check_endpoint", probe)
    result = readiness.wait_ready(timeout=2, interval=0.01, request_timeout=3)
    assert result["result"] == "passed"
    assert len(identities) == peak == 3
    assert len(budgets) == 12 and all(0 < value <= 2 for value in budgets)
    assert max(budgets[-3:]) < min(budgets[:3])


def test_actual_trickling_body_cannot_extend_the_common_deadline(monkeypatch):
    stop_body = threading.Event()
    body_started = threading.Event()
    result = []

    def trickle(stream):
        body_started.set()
        while not stop_body.wait(0.02):
            stream.write(b" ")
            stream.flush()

    with server(lambda path, count: (200, trickle if path == "/grafana" else b"ready")) as (
        port,
        _,
    ):
        monkeypatch.setattr(readiness, "ENDPOINTS", endpoints(port))
        coordinator = threading.Thread(
            target=lambda: result.append(
                readiness.wait_ready(timeout=0.4, interval=0.01, request_timeout=0.2)
            )
        )
        try:
            coordinator.start()
            coordinator.join(2)
            assert body_started.is_set(), "Exercise a real incomplete HTTP response body"
            assert not coordinator.is_alive(), "A trickle must not reset the global deadline"
            assert result[0]["result"] == "failed" and "grafana" in result[0]["pending"]
        finally:
            stop_body.set()
            coordinator.join(5)


def failure_summary():
    return {
        "result": "failed",
        "reason": "deadline_exhausted",
        "deadline_seconds": 180,
        "attempts": {"prometheus": 4, "node-exporter": 4, "grafana": 4},
        "last": {
            "prometheus": {"reason": "ready", "http_status": 200},
            "node-exporter": {"reason": "ready", "http_status": 200},
            "grafana": {"reason": "connection_refused", "errno": 111},
        },
        "ready": ["prometheus", "node-exporter"],
        "pending": ["grafana"],
    }


def test_summary_whitelist_drops_bodies_and_rejects_invalid_counts_or_claims():
    value = failure_summary()
    value["stderr"] = "private-secret"
    value["last"]["grafana"]["body"] = "private-secret"
    assert readiness.safe_summary(value) == failure_summary()
    for field, replacement in (
        ("deadline_seconds", True),
        ("deadline_seconds", 181),
        ("pending", ["private"]),
        ("ready", ["grafana", "prometheus"]),
    ):
        assert readiness.safe_summary({**value, field: replacement}) == {}
    for count in (True, -1, 1001, "private"):
        assert (
            readiness.safe_summary({**value, "attempts": {**value["attempts"], "grafana": count}})
            == {}
        )


def test_cli_internal_failure_never_prints_exception_text(monkeypatch, capsys):
    def fail():
        raise RuntimeError("private-secret")

    monkeypatch.setattr(readiness, "wait_ready", fail)
    assert readiness.main() == 1
    output = capsys.readouterr()
    assert output.err == ""
    prefix = "SUDO_OBSERVABILITY_READINESS "
    assert output.out.startswith(prefix)
    assert json.loads(output.out.removeprefix(prefix)) == {
        "result": "failed",
        "reason": "readiness_internal_error",
    }
    assert "private-secret" not in output.out
