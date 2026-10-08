"""Real HTTP startup delays remain distinct from a failed recovered service."""

import json
import socket
import sys
import threading
import urllib.error
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import ci_recovery_platform as platform


@contextmanager
def startup_server(*, permanent=False):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            body = b'{"database":"ok"}' if self.path == "/grafana" else b"ready"
            unavailable = self.path == "/grafana" and (permanent or requests.count(self.path) < 3)
            self.send_response(503 if unavailable else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port, requests
    finally:
        server.shutdown()
        thread.join(5)
        server.server_close()


def endpoints(port):
    return tuple(
        (name, f"http://127.0.0.1:{port}/{name}", name == "grafana")
        for name in ("prometheus", "node-exporter", "grafana")
    )


@pytest.fixture
def local_readiness(monkeypatch):
    original = platform.request

    def dynamic_port(url, **kwargs):
        if kwargs.pop("monitoring", False):
            assert url.endswith("/grafana")
            # Only the fixture endpoint uses a dynamic port; production keeps
            # request()'s exact 127.0.0.1:3000 boundary.
            kwargs["headers"] = {"Host": "localhost:3000"}
        return original(url, **kwargs)

    monkeypatch.setattr(platform, "request", dynamic_port)


@pytest.fixture
def readiness_clock(monkeypatch):
    clock = SimpleNamespace(now=0.0)

    def sleep(seconds):
        assert seconds >= 0
        clock.now += seconds

    # Keep the HTTP server's real clock untouched. Logical retries leave each
    # real request its full three-second budget, regardless of runner load.
    monkeypatch.setattr(platform, "time", SimpleNamespace(monotonic=lambda: clock.now, sleep=sleep))
    return clock


def test_reboot_waits_for_actual_delayed_grafana_http_without_restarting_services(
    monkeypatch, local_readiness
):
    with startup_server() as (port, requests):
        monkeypatch.setattr(platform, "MONITORING_READY", endpoints(port))

        def no_service_mutation(*args, **kwargs):
            raise AssertionError("Readiness must not start or restart a service")

        monkeypatch.setattr(platform.subprocess, "run", no_service_mutation)
        result = platform.wait_monitoring_ready(timeout=3, interval=0.01)
    assert result["attempts"] == {"prometheus": 1, "node-exporter": 1, "grafana": 3}
    assert requests.count("/grafana") == 3
    assert result["services_restarted_by_check"] is False


def test_a_permanently_failed_monitoring_endpoint_remains_fatal_and_diagnostic(
    monkeypatch, local_readiness, readiness_clock
):
    calls = []

    def status(args, **kwargs):
        calls.append(args)
        return SimpleNamespace(
            stdout="ActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=1\nSecret=password\n"
        )

    monkeypatch.setattr(platform.subprocess, "run", status)
    with startup_server(permanent=True) as (port, requests):
        monkeypatch.setattr(platform, "MONITORING_READY", endpoints(port))
        with pytest.raises(platform.MonitoringReadinessFailure) as caught:
            platform.wait_monitoring_ready(timeout=9, interval=3)
    evidence = caught.value.readiness
    assert evidence["attempts"] == {"prometheus": 1, "node-exporter": 1, "grafana": 3}
    assert requests.count("/grafana") == 3
    assert readiness_clock.now == 9
    assert evidence["last"] == {"grafana": {"http_status": 503}}
    assert len(calls) == len(platform.MONITORING)
    assert all(args[:2] == ["systemctl", "show"] for args in calls)
    assert "password" not in json.dumps(evidence)
    assert all(state["ActiveState"] == "failed" for state in evidence["units"].values())


def test_a_final_readiness_timeout_replaces_an_earlier_actual_http_failure(
    monkeypatch, local_readiness, readiness_clock
):
    calls = []
    budgets = []
    http_failures = []
    grafana_attempts = 0
    real_request = platform.request

    def final_timeout(url, **kwargs):
        nonlocal grafana_attempts
        budgets.append(kwargs["timeout"])
        if url.endswith("/grafana"):
            grafana_attempts += 1
            if grafana_attempts == 2:
                readiness_clock.now += kwargs["timeout"]
                raise TimeoutError("private endpoint?token=hidden")
        try:
            return real_request(url, **kwargs)
        except urllib.error.HTTPError as error:
            http_failures.append(error.code)
            raise

    def status(args, **kwargs):
        calls.append(args)
        return SimpleNamespace(
            stdout="ActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=1\nSecret=password\n"
        )

    monkeypatch.setattr(platform, "request", final_timeout)
    monkeypatch.setattr(platform.subprocess, "run", status)
    with startup_server(permanent=True) as (port, requests):
        monkeypatch.setattr(platform, "MONITORING_READY", endpoints(port))
        with pytest.raises(platform.MonitoringReadinessFailure) as caught:
            platform.wait_monitoring_ready(timeout=6, interval=3)
    evidence = caught.value.readiness
    assert evidence["attempts"] == {"prometheus": 1, "node-exporter": 1, "grafana": 2}
    assert requests == ["/prometheus", "/node-exporter", "/grafana"]
    assert budgets == [3, 3, 3, 3]
    assert http_failures == [503]
    assert readiness_clock.now == 6
    assert evidence["last"] == {"grafana": {"reason": "readiness_timeout_or_invalid_json"}}
    assert len(calls) == len(platform.MONITORING)
    assert all(args[:2] == ["systemctl", "show"] for args in calls)
    assert all(state["ActiveState"] == "failed" for state in evidence["units"].values())
    assert "hidden" not in json.dumps(evidence)
    assert "password" not in json.dumps(evidence)


def test_actual_failed_connection_reports_only_safe_diagnostics():
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    with pytest.raises(platform.TransportFailure) as caught:
        platform.request(f"http://127.0.0.1:{port}/private?token=hidden", timeout=1)
    assert caught.value.transport["endpoint"] == "platform-http"
    assert caught.value.transport["error_type"]
    if "errno" in caught.value.transport:
        assert type(caught.value.transport["errno"]) is int
    assert "hidden" not in json.dumps(caught.value.transport)


@pytest.mark.parametrize("code", [111, True, -1, 65536, "private"])
def test_transport_errno_is_bounded_and_never_raw_exception_text(code):
    cause = SimpleNamespace(errno=code)
    evidence = platform.TransportFailure(
        "http://127.0.0.1:3000/private?token=hidden", SimpleNamespace(reason=cause)
    ).transport
    assert evidence["endpoint"] == "grafana"
    assert ("errno" in evidence) == (type(code) is int and code == 111)
    assert "hidden" not in json.dumps(evidence)


def test_certificate_failure_keeps_strict_verification_error(monkeypatch):
    import ssl

    error = ssl.SSLCertVerificationError(1, "fixture")

    def refused(*args, **kwargs):
        raise urllib.error.URLError(error)

    monkeypatch.setattr(
        platform.urllib.request, "build_opener", lambda *args: SimpleNamespace(open=refused)
    )
    with pytest.raises(urllib.error.URLError) as caught:
        platform.request("https://dev.sudo.kevin.moe/", timeout=1)
    assert caught.value.reason is error


def test_grafana_readiness_uses_the_configured_domain_host_without_credentials(monkeypatch):
    seen = []

    def opened(request, **kwargs):
        seen.append(request)
        return object()

    monkeypatch.setattr(
        platform.urllib.request, "build_opener", lambda *args: SimpleNamespace(open=opened)
    )
    platform.request("http://127.0.0.1:3000/api/health", monitoring=True, timeout=3)
    assert seen[0].get_header("Host") == "localhost:3000"
    assert seen[0].get_header("Authorization") is None
