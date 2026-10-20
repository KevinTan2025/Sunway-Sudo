from status_support import ROOT

from contextlib import contextmanager
import http.client
import os
import signal
import socket
import ssl
import subprocess
import sys
import time

import pytest

DOMAIN = "status.sudo.kevin.moe"


@contextmanager
def status_site(tmp_path, binary, template):
    listeners = [socket.socket(), socket.socket()]
    for listener in listeners:
        listener.bind(("127.0.0.1", 0))
    ports = [listener.getsockname()[1] for listener in listeners]
    for listener in listeners:
        listener.close()
    certificate, key = tmp_path / "certificate.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=" + DOMAIN,
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ],
        check=True,
        capture_output=True,
        timeout=20,
    )
    public = tmp_path / "state/public"
    (public / "fonts").mkdir(parents=True)
    (public / "index.html").write_text("<!doctype html><title>SUDO status</title>")
    (public / "status.json").write_text('{"format": 1}\n')
    (public / "fonts/inter-latin-wght-normal.woff2").write_bytes(b"font")
    (tmp_path / "state/status.sqlite3").write_text("private evidence")
    (public / "status.sqlite3").write_text("must never be served")
    acme = tmp_path / "acme/.well-known/acme-challenge"
    acme.mkdir(parents=True)
    (acme / "token").write_text("challenge")
    site = (ROOT / "deploy" / template).read_text()
    for original, replacement in {
        "/var/lib/sudo-status/public": str(public),
        "/var/lib/sudo-status-acme": str(tmp_path / "acme"),
        f"/etc/letsencrypt/live/{DOMAIN}/fullchain.pem": str(certificate),
        f"/etc/letsencrypt/live/{DOMAIN}/privkey.pem": str(key),
    }.items():
        site = site.replace(original, replacement)
    for original, replacement in zip((80, 443), ports, strict=True):
        site = site.replace(f"listen {original} ", f"listen 127.0.0.1:{replacement} ")
        site = site.replace(f"listen {original};", f"listen 127.0.0.1:{replacement};")
        site = "\n".join(
            line for line in site.splitlines() if f"listen [::]:{original}" not in line
        )
    temporary = "\n".join(
        f'{name}_temp_path "{tmp_path / name}";'
        for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    )
    config = tmp_path / "nginx.conf"
    config.write_text(
        f'daemon off; master_process off; pid "{tmp_path / "nginx.pid"}"; '
        f'error_log "{tmp_path / "nginx.log"}" notice; events {{ worker_connections 64; }} '
        "http { types { text/html html; application/json json; font/woff2 woff2; } "
        f"default_type application/octet-stream;\n{temporary}\n{site}\n}}"
    )
    process = subprocess.Popen(
        [binary, "-p", str(tmp_path) + "/", "-c", str(config)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10
        while True:
            assert process.poll() is None, (tmp_path / "nginx.log").read_text()
            try:
                with socket.create_connection(("127.0.0.1", ports[0]), timeout=0.2):
                    break
            except OSError:
                assert time.monotonic() < deadline
                time.sleep(0.05)
        yield ports
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGQUIT)
            process.wait(timeout=10)


def binary_or_skip():
    if sys.platform != "linux":
        pytest.skip("Real Nginx validation requires Linux")
    binary = os.environ.get("SUDO_TEST_NGINX")
    if not binary:
        pytest.skip("Set SUDO_TEST_NGINX for actual status site validation")
    return binary


def plain(port, path, *, host=DOMAIN):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    connection.request("GET", path, headers={"Host": host})
    response = connection.getresponse()
    result = response.status, dict(response.getheaders()), response.read()
    connection.close()
    return result


def test_status_site_serves_only_the_generated_page(tmp_path):
    binary = binary_or_skip()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    class Connection(http.client.HTTPSConnection):
        def connect(self):
            raw = socket.create_connection(("127.0.0.1", self.port), timeout=3)
            self.sock = context.wrap_socket(raw, server_hostname=DOMAIN)

    with status_site(tmp_path, binary, "status-nginx.conf") as (http_port, https_port):

        def request(path, method="GET", host=DOMAIN):
            connection = Connection(DOMAIN, https_port, timeout=3, context=context)
            connection.request(
                method, path, body="x" if method == "POST" else None, headers={"Host": host}
            )
            response = connection.getresponse()
            result = response.status, dict(response.getheaders()), response.read()
            connection.close()
            return result

        status, headers, body = request("/")
        assert status == 200 and b"SUDO status" in body
        assert "default-src 'none'" in headers["Content-Security-Policy"]
        assert headers["Cache-Control"] == "no-cache"
        assert headers["X-Content-Type-Options"] == "nosniff"
        status, headers, body = request("/status.json")
        assert status == 200 and headers["Content-Type"] == "application/json"
        assert request("/", method="HEAD")[0] == 200
        assert request("/", method="POST")[0] == 403
        assert request("/fonts/inter-latin-wght-normal.woff2")[0] == 200
        for path in (
            "/index.html",
            "/status.sqlite3",
            "/../status.sqlite3",
            "/fonts/",
            "/exports/",
        ):
            assert request(path)[0] in (400, 404)
        with pytest.raises(http.client.RemoteDisconnected):
            request("/", host="unknown.invalid")
        status, headers, _ = plain(http_port, "/anything?x=1")
        assert status == 308 and headers["Location"] == f"https://{DOMAIN}/anything?x=1"
        assert plain(http_port, "/.well-known/acme-challenge/token")[2] == b"challenge"
    assert not (tmp_path / "access.log").exists()


def test_bootstrap_site_answers_only_acme_challenges(tmp_path):
    binary = binary_or_skip()
    with status_site(tmp_path, binary, "status-nginx-bootstrap.conf") as (http_port, _):
        assert plain(http_port, "/.well-known/acme-challenge/token")[2] == b"challenge"
        assert plain(http_port, "/")[0] == 503
        with pytest.raises(http.client.RemoteDisconnected):
            plain(http_port, "/", host="unknown.invalid")


def test_systemd_unit_runs_the_installed_module_with_restart():
    unit = (ROOT / "deploy/status-collector.service").read_text()
    assert "Restart=always" in unit
    assert "-m sudo_status --db /var/lib/sudo-status/status.sqlite3 run" in unit
    assert "After=network-online.target time-sync.target" in unit
    assert "WorkingDirectory=/opt/sudo-status" in unit
    timer = (ROOT / "deploy/status-export.timer").read_text()
    assert "OnCalendar=*-*-* 00:10:00 UTC" in timer and "Persistent=true" in timer
