from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
from threading import Event, Thread
import time

import pytest

from sudo_mirror import cli, monitor as module
from sudo_mirror.alerts import AlertStore
from sudo_mirror.database import connect
from sudo_mirror.monitor import Monitor, local_certificate_status


@pytest.fixture(scope="module")
def certificates(tmp_path_factory):
    directory = tmp_path_factory.mktemp("certificate-monitor")
    executable = shutil.which("openssl")
    fallback = Path("C:/Program Files/Git/usr/bin/openssl.exe")
    if executable is None and fallback.is_file():
        executable = str(fallback)
    if executable is None:
        pytest.skip("Real local TLS fixtures require OpenSSL")
    for name, days in (("healthy", 30), ("expiring", 1)):
        subprocess.run(
            [
                executable,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                f"{name}.key",
                "-out",
                f"{name}.pem",
                "-days",
                str(days),
                "-subj",
                "/CN=mirror.test",
                "-addext",
                "subjectAltName=DNS:mirror.test",
            ],
            cwd=directory,
            capture_output=True,
            check=True,
            timeout=30,
        )
    return directory


@contextmanager
def certificate_server(directory, name="healthy"):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle(self):
            try:
                super().handle()
            except (ConnectionResetError, ssl.SSLError):
                # The observer intentionally closes after TLS without HTTP.
                pass

        def do_GET(self):
            requests.append(self.path)
            self.send_response(500)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / f"{name}.pem", directory / f"{name}.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    trusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trusted.load_verify_locations(cafile=str(directory / f"{name}.pem"))
    try:
        yield server.server_port, trusted, requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_real_tls_reads_public_certificate_with_sni_and_without_http_or_dns(
    certificates, monkeypatch, tmp_path
):
    with certificate_server(certificates) as (port, trusted, requests):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_: (_ for _ in ()).throw(AssertionError("DNS is forbidden")),
        )
        monkeypatch.setenv("HTTPS_PROXY", "http://invalid-proxy.example:1234")
        keylog = tmp_path / "must-not-exist"
        monkeypatch.setenv("SSLKEYLOGFILE", str(keylog))
        result = local_certificate_status("mirror.test", _context=trusted, _port=port)
        assert result["outcome"] == "healthy"
        assert result["reason"] == "certificate_valid"
        assert result["expires_at"] - time.time() > 29 * 86400
        assert requests == [] and not keylog.exists()
        assert "mirror.test" not in json.dumps(result)


def test_real_expiring_certificate_has_warning_and_exact_threshold(certificates):
    with certificate_server(certificates, "expiring") as (port, trusted, _):
        result = local_certificate_status("mirror.test", _context=trusted, _port=port)
        assert result["outcome"] == "unhealthy" and result["severity"] == "warning"
        assert result["reason"] == "certificate_expiring"
    with certificate_server(certificates) as (port, trusted, _):
        valid = local_certificate_status("mirror.test", _context=trusted, _port=port)
        threshold = valid["expires_at"] - 14 * 86400
        assert (
            local_certificate_status(
                "mirror.test", now=threshold - 1, _context=trusted, _port=port
            )["outcome"]
            == "healthy"
        )
        assert (
            local_certificate_status("mirror.test", now=threshold, _context=trusted, _port=port)[
                "reason"
            ]
            == "certificate_expiring"
        )
        assert (
            local_certificate_status(
                "mirror.test", now=valid["expires_at"], _context=trusted, _port=port
            )["severity"]
            == "critical"
        )
        assert (
            local_certificate_status(
                "mirror.test", now=valid["not_before"] - 1, _context=trusted, _port=port
            )["reason"]
            == "certificate_outside_validity"
        )


def test_real_untrusted_certificate_and_wrong_hostname_are_critical(certificates):
    with certificate_server(certificates) as (port, trusted, requests):
        untrusted = local_certificate_status("mirror.test", _port=port)
        mismatch = local_certificate_status("wrong.example", _context=trusted, _port=port)
        for result in (untrusted, mismatch):
            assert result["outcome"] == "unhealthy" and result["severity"] == "critical"
            assert result["reason"] == "certificate_rejected" and result["expires_at"] is None
        assert requests == []


def test_plain_tcp_peer_cannot_stall_observer_past_three_second_socket_budget():
    stop = Event()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)

    def peer():
        with listener:
            with listener.accept()[0]:
                stop.wait(5)

    thread = Thread(target=peer, daemon=True)
    thread.start()
    try:
        started = time.monotonic()
        result = local_certificate_status("mirror.test", _port=listener.getsockname()[1])
        assert result["reason"] == "local_tls_unavailable" and result["severity"] == "critical"
        assert time.monotonic() - started < 3.75
    finally:
        stop.set()
        thread.join(timeout=5)


def test_verification_cannot_be_disabled(certificates):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    result = local_certificate_status("mirror.test", _context=context)
    assert result["outcome"] == "unknown" and result["reason"] == "trust_configuration_unavailable"


@pytest.mark.parametrize(
    "host",
    [
        "https://mirror.test",
        "name/path",
        "name:443",
        "bad..test",
        "-bad.test",
        "bad-.test",
        "a" * 64 + ".test",
        "a\x00b",
        "",
    ],
)
def test_invalid_hostname_never_reaches_network(host, monkeypatch):
    monkeypatch.setattr(
        socket, "socket", lambda *_: (_ for _ in ()).throw(AssertionError("network"))
    )
    with pytest.raises(ValueError):
        local_certificate_status(host)


@pytest.mark.parametrize("days", [0, 91, True])
def test_warning_window_is_bounded(days):
    with pytest.raises(ValueError):
        local_certificate_status("mirror.test", warning_days=days)


def test_certificate_alert_deduplicates_escalates_keeps_unknown_and_resolves_fresh_only(
    db_path, monkeypatch
):
    observation = {
        "outcome": "unhealthy",
        "severity": "warning",
        "reason": "certificate_expiring",
        "expires_at": 500,
        "not_before": 1,
        "warning_days": 14,
    }
    monkeypatch.setattr(module, "local_certificate_status", lambda *a, **k: observation.copy())
    monitor = Monitor(db_path)
    monitor.certificate("mirror.test", observed_at=100)
    alert = AlertStore(db_path).public_list()["alerts"][0]
    AlertStore(db_path).acknowledge(alert["id"], actor="test-operator", now=101)
    monitor.certificate("mirror.test", observed_at=102)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "acknowledged"
    observation.update(severity="critical", reason="certificate_rejected")
    monitor.certificate("mirror.test", observed_at=103)
    alert = AlertStore(db_path).public_list()["alerts"][0]
    assert alert["state"] == "open" and alert["severity"] == "critical"
    monkeypatch.setattr(
        module,
        "local_certificate_status",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("private sampler detail")),
    )
    assert monitor.certificate("mirror.test", observed_at=104)["outcome"] == "unknown"
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"
    observation.update(outcome="healthy", severity="warning", reason="certificate_valid")
    monkeypatch.setattr(module, "local_certificate_status", lambda *a, **k: observation.copy())
    monitor.certificate("mirror.test", observed_at=103.5)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"
    monitor.certificate("mirror.test", observed_at=105)
    report = AlertStore(db_path).public_list()
    assert len(report["alerts"]) == 1 and report["alerts"][0]["state"] == "resolved"
    assert "private sampler detail" not in json.dumps(report) and "mirror.test" not in json.dumps(
        report
    )
    with connect(db_path, readonly=True) as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM alert_events WHERE event='escalated'"
            ).fetchone()[0]
            == 1
        )
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM monitor_observations WHERE code='tls_certificate'"
            ).fetchone()[0]
            == 1
        )


def test_collect_once_only_enables_tls_explicitly(db_path, monkeypatch):
    calls = []
    monkeypatch.setattr(
        Monitor,
        "certificate",
        lambda self, host, **kw: calls.append((host, kw)) or {"outcome": "healthy"},
    )
    Monitor(db_path).collect_once()
    assert calls == []
    result = Monitor(db_path).collect_once(tls_hostname="mirror.test", tls_warning_days=14)
    assert (
        calls[0][0] == "mirror.test"
        and result["collected"]["tls-certificate"]["outcome"] == "healthy"
    )


def test_cli_uses_configured_hostname_and_cannot_select_remote_target(db_path, monkeypatch, capsys):
    collected = {}
    monkeypatch.setenv("SUDO_DB_PATH", str(db_path))
    monkeypatch.setenv("SUDO_PUBLIC_BASE_URL", "https://dev.sudo.kevin.moe")
    monkeypatch.setattr(sys, "argv", ["sudo-mirror", "monitor", "once", "--tls-certificate"])
    monkeypatch.setattr(Monitor, "collect_once", lambda self, **kw: collected.update(kw) or {})
    assert cli.main() == 0
    assert collected["tls_hostname"] == "dev.sudo.kevin.moe" and collected["tls_warning_days"] == 14
    assert "tls_port" not in collected
    capsys.readouterr()
    for origin in ("", "https://dev.sudo.kevin.moe:8443"):
        monkeypatch.setenv("SUDO_PUBLIC_BASE_URL", origin)
        with pytest.raises(SystemExit) as error:
            cli.main()
        assert error.value.code == 1


def test_monitor_unit_keeps_tls_loopback_and_private_keys_unreferenced():
    unit = (Path(__file__).resolve().parents[2] / "deploy/sudo-monitor.service").read_text()
    assert "--tls-certificate --tls-warning-days 14" in unit
    assert "RestrictAddressFamilies=AF_UNIX AF_INET" in unit
    assert "IPAddressDeny=any" in unit and "IPAddressAllow=localhost" in unit
    assert "privkey" not in unit and "/etc/letsencrypt" not in unit
