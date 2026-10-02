"""Exercise request diagnostics with the deployed anonymous Nginx log policy."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

import pytest


DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
SOURCES = (
    "nginx-development.conf",
    "enable-development-https.sh",
    "bootstrap-development.sh",
    "apt-nginx-http.conf",
)


def log_policy():
    source = (DEPLOY / "nginx-development.conf").read_text()
    log_format = re.search(r"^log_format sudo_development .*;$", source, re.M)
    request_error = re.search(r"^\s*(error_log [^;]+;)$", source, re.M)
    assert log_format and request_error
    return log_format[0], request_error[1]


@pytest.mark.parametrize("name", SOURCES)
def test_every_managed_server_overrides_request_error_persistence(name):
    source = (DEPLOY / name).read_text()
    servers = re.findall(r"^server\s*\{", source, re.M)
    errors = re.findall(r"^\s*error_log\s+([^;]+);", source, re.M)
    assert servers and len(errors) == len(servers)
    assert all(value == "/dev/null warn" for value in errors)


def test_privacy_safe_fresh_bootstrap_and_acme_baselines_remain_accepted():
    bootstrap = (DEPLOY / "bootstrap-development.sh").read_text()
    enable = (DEPLOY / "enable-development-https.sh").read_text()
    first = re.search(r"cat >\"\$site_file\" <<'NGINX'\n(.*?)\nNGINX\n", bootstrap, re.S)
    fragments = re.findall(r"cat [^\n]*<<'NGINX'\n(.*?)\nNGINX\n", enable, re.S)
    assert first and len(fragments) == 4
    baselines = (first[1] + "\n", fragments[0] + "\n" + fragments[2] + "\n")
    accepted = re.search(r"case \"\$site_digest\" in\n\s+([a-f0-9|]+)\) ;;", enable)
    assert accepted
    assert all(hashlib.sha256(value.encode()).hexdigest() in accepted[1] for value in baselines)


@contextmanager
def nginx(binary, directory, *, private):
    directory.mkdir()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    log_format, error_log = log_policy()
    if not private:
        # Negative control: the prior request-error policy persists the client.
        error_log = f'error_log "{directory / "request.log"}" info;'
    temporary_paths = "\n".join(
        f'{name}_temp_path "{directory / name}";'
        for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    )
    config = directory / "nginx.conf"
    config.write_text(
        f'''daemon off;
master_process off;
pid "{directory / "nginx.pid"}";
error_log "{directory / "global.log"}" notice;
events {{ worker_connections 32; }}
http {{
    {log_format}
    {temporary_paths}
    access_log "{directory / "access.log"}" sudo_development;
    server {{
        listen 127.0.0.1:{port} default_server;
        server_name privacy-fixture.invalid;
        {error_log}
        location / {{ deny all; }}
    }}
}}
'''
    )
    launcher = directory / "launcher.log"
    with launcher.open("wb") as diagnostic:
        process = subprocess.Popen(
            [binary, "-p", str(directory) + "/", "-c", str(config)],
            stdout=diagnostic,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 10
            while True:
                assert process.poll() is None, "Isolated Nginx exited before accepting requests"
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        pytest.fail("Isolated Nginx did not become ready")
                    time.sleep(0.05)
            yield port
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGQUIT)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            assert process.returncode == 0, "Isolated Nginx did not exit cleanly"


def request(port, content):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
        connection.sendall(content)
        connection.shutdown(socket.SHUT_WR)
        response = b""
        while chunk := connection.recv(4096):
            response += chunk
            assert len(response) < 32768, "Unexpected fixture response size"
    return int(response.split(b" ", 2)[1])


@pytest.mark.skipif(sys.platform != "linux", reason="Real Nginx runtime requires Linux")
def test_denied_and_malformed_requests_keep_only_anonymous_status_records(tmp_path):
    binary = os.environ.get("SUDO_TEST_NGINX")
    if not binary:
        pytest.skip("Set SUDO_TEST_NGINX to run the real Nginx privacy regression")
    assert Path(binary).is_absolute() and Path(binary).is_file()
    requests = (
        (
            b"GET /denied-fixture HTTP/1.1\r\nHost: privacy-fixture.invalid\r\nConnection: close\r\n\r\n",
            403,
        ),
        (
            b"GET /malformed-fixture HTTP/1.1\r\nHost: privacy-fixture.invalid\r\nHost: duplicate.invalid\r\nConnection: close\r\n\r\n",
            400,
        ),
    )
    for private in (False, True):
        directory = tmp_path / ("private" if private else "negative-control")
        with nginx(binary, directory, private=private) as port:
            for payload, expected in requests:
                assert request(port, payload) == expected
            # A response EOF can precede Nginx's lingering-close finalizer.
            # Single-process SIGQUIT exits immediately, so observe the actual
            # completed request logs before entering the shutdown context.
            deadline = time.monotonic() + 3
            while True:
                lines = (directory / "access.log").read_text().splitlines()
                logged = [line.split() for line in lines]
                if all(
                    any(
                        len(fields) == 5 and fields[1:3] == ["GET", str(status)]
                        for fields in logged
                    )
                    for _, status in requests
                ):
                    break
                if time.monotonic() >= deadline:
                    pytest.fail("Nginx did not finalize both anonymous request status records")
                time.sleep(0.01)
        records = (directory / "access.log").read_text().splitlines()
        statuses = []
        for record in records:
            fields = record.split()
            assert len(fields) == 5, "Access record must contain exactly five anonymous fields"
            assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\S+", fields[0])
            assert fields[1] in {"GET", "-"}
            assert re.fullmatch(r"\d{3}", fields[2])
            assert fields[3].isdigit() and re.fullmatch(r"\d+\.\d{3}", fields[4])
            statuses.append(int(fields[2]))
        assert 403 in statuses and 400 in statuses
        diagnostics = b"".join(path.read_bytes() for path in directory.glob("*.log"))
        contains_identity = b"client:" in diagnostics or b"127.0.0.1" in diagnostics
        contains_request = b"/denied-fixture" in diagnostics or b"/malformed-fixture" in diagnostics
        if private:
            assert not contains_identity, "Client identity persisted in request diagnostics"
            assert not contains_request, "Request details persisted in diagnostics"
            assert not (directory / "request.log").exists()
            # Service lifecycle diagnostics are retained outside server context.
            assert (directory / "global.log").stat().st_size > 0
        else:
            assert contains_identity and contains_request, (
                "Negative control did not reproduce the leak"
            )
