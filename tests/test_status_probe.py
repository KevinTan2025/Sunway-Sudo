from status_support import ROOT  # noqa: F401  (adds the status package to the path)

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
from threading import Thread
import time

import pytest
from sudo_status import config
from sudo_status.probe import Requester, resolve


@pytest.fixture(scope="module")
def certificates(tmp_path_factory):
    directory = tmp_path_factory.mktemp("status-tls")
    executable = shutil.which("openssl")
    fallback = Path("C:/Program Files/Git/usr/bin/openssl.exe")
    if executable is None and fallback.is_file():
        executable = str(fallback)
    if executable is None:
        pytest.skip("TLS tests require OpenSSL for an isolated local certificate")
    subprocess.run(
        [
            executable,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
            "-days",
            "1",
            "-subj",
            "/CN=" + config.ORIGIN_HOST,
            "-addext",
            "subjectAltName=DNS:" + config.ORIGIN_HOST,
        ],
        cwd=directory,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return directory


@contextmanager
def tls_server(certificates, responder, address="127.0.0.1"):
    requests = []

    class Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ":" in address else socket.AF_INET

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def respond(self):
            requests.append((self.command, self.path, dict(self.headers)))
            status, headers, body = responder(self.command, self.path)
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            if "Content-Length" not in headers:
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                if self.command != "HEAD":
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass

        do_GET = do_HEAD = respond

    server = Server((address, 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificates / "cert.pem", certificates / "key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    trusted = ssl.create_default_context(cafile=str(certificates / "cert.pem"))
    try:
        yield server.server_address[1], requests, trusted
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def pinned(port, trusted, address="127.0.0.1", **options):
    return Requester(context=trusted, resolver=lambda *_: address, port=port, **options)


def test_get_verifies_tls_for_the_hostname_and_sends_no_credentials(certificates):
    respond = lambda *_: (200, {"Content-Type": "application/json"}, b'{"status":"ready"}')  # noqa: E731
    with tls_server(certificates, respond) as (port, requests, trusted):
        reply = pinned(port, trusted).request(
            config.ORIGIN_HOST, "GET", "/readyz", "v4", body_limit=1024
        )
    assert (reply.reason, reply.status, reply.body) == (None, 200, b'{"status":"ready"}')
    assert reply.address == "127.0.0.1" and reply.elapsed_ms >= 0
    method, path, headers = requests[0]
    # Production uses port 443, where the Host header carries no port.
    assert (method, path, headers["Host"]) == ("GET", "/readyz", f"{config.ORIGIN_HOST}:{port}")
    assert headers["User-Agent"] == config.USER_AGENT
    assert headers["Accept-Encoding"] == "identity"
    assert "Authorization" not in headers and "Cookie" not in headers


def test_head_reads_headers_without_a_body(certificates):
    respond = lambda *_: (200, {"Content-Length": "3992977408"}, b"")  # noqa: E731
    with tls_server(certificates, respond) as (port, requests, trusted):
        reply = pinned(port, trusted).request(config.ORIGIN_HOST, "HEAD", "/iso/x.iso", "v4")
    assert (reply.reason, reply.status, reply.body) == (None, 200, b"")
    assert reply.headers["content-length"] == "3992977408"
    assert requests[0][0] == "HEAD"


def test_untrusted_or_mismatched_certificates_are_rejected_before_any_request(certificates):
    with tls_server(certificates, lambda *_: (200, {}, b"")) as (port, requests, trusted):
        untrusted = Requester(resolver=lambda *_: "127.0.0.1", port=port).request(
            config.ORIGIN_HOST, "HEAD", "/", "v4"
        )
        mismatch = pinned(port, trusted).request("other.invalid", "HEAD", "/", "v4")
    assert untrusted.reason == mismatch.reason == "tls_verification_failed"
    assert untrusted.status is None and requests == []
    with pytest.raises(ValueError):
        Requester(context=ssl._create_unverified_context())


def test_redirects_are_recorded_but_never_followed(certificates):
    respond = lambda *_: (301, {"Location": "https://attacker.invalid/"}, b"")  # noqa: E731
    with tls_server(certificates, respond) as (port, requests, trusted):
        reply = pinned(port, trusted).request(
            config.ORIGIN_HOST, "GET", "/readyz", "v4", body_limit=64
        )
    assert (reply.reason, reply.status) == (None, 301)
    assert len(requests) == 1


def test_oversized_bodies_are_discarded(certificates):
    respond = lambda *_: (200, {"Content-Type": "application/json"}, b"x" * 5000)  # noqa: E731
    with tls_server(certificates, respond) as (port, _, trusted):
        reply = pinned(port, trusted).request(
            config.ORIGIN_HOST, "GET", "/readyz", "v4", body_limit=1024
        )
    assert (reply.reason, reply.body) == ("body_limit_exceeded", b"")


def test_total_budget_ends_a_request_whose_server_never_answers(certificates):
    def stall(*_):
        time.sleep(3)
        return 200, {}, b""

    with tls_server(certificates, stall) as (port, _, trusted):
        started = time.monotonic()
        reply = pinned(port, trusted, connect_timeout=1, total_timeout=1).request(
            config.ORIGIN_HOST, "GET", "/readyz", "v4", body_limit=64
        )
        elapsed = time.monotonic() - started
    assert reply.reason == "request_timeout"
    assert elapsed < 2.5


def test_dns_and_connection_failures_have_distinct_reasons():
    def no_address(*_):
        raise socket.gaierror(socket.EAI_NONAME, "no address")

    assert Requester(resolver=no_address).request(config.ORIGIN_HOST, "GET", "/", "v6").reason == (
        "dns_failed"
    )
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    refused = Requester(resolver=lambda *_: "127.0.0.1", port=port, connect_timeout=2).request(
        config.ORIGIN_HOST, "HEAD", "/", "v4"
    )
    if sys.platform == "linux":
        assert refused.reason == "connection_refused"
    else:
        # Windows retries a refused connection until the connect budget ends.
        assert refused.reason in ("connection_refused", "connection_failed", "request_timeout")


def test_requests_are_pinned_to_the_requested_family(certificates):
    assert resolve("127.0.0.1", "v4", 443) == "127.0.0.1"
    if not socket.has_ipv6:
        pytest.skip("IPv6 is unavailable")
    try:
        probe = socket.socket(socket.AF_INET6)
        probe.bind(("::1", 0))
        probe.close()
    except OSError:
        pytest.skip("IPv6 loopback is unavailable")
    respond = lambda *_: (200, {"Content-Length": "2048"}, b"")  # noqa: E731
    with tls_server(certificates, respond, address="::1") as (port, _, trusted):
        reply = pinned(port, trusted, address="::1").request(config.ORIGIN_HOST, "HEAD", "/", "v6")
    assert (reply.reason, reply.status, reply.address) == (None, 200, "::1")
