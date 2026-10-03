"""Exercise the guest's actual certificate commands with strict HTTPS clients."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.request

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import ci_recovery_platform as platform


def generate(directory, *, omit_ca_usage=False):
    bash = os.environ.get("SUDO_TEST_BASH") or shutil.which("bash")
    openssl = os.environ.get("SUDO_TEST_OPENSSL") or shutil.which("openssl")
    if not bash or not openssl:
        pytest.skip("Bash and OpenSSL are required for the actual guest certificate regression")
    if os.name == "nt" and not os.environ.get("SUDO_TEST_BASH"):
        pytest.skip("Set SUDO_TEST_BASH to a working native Bash on Windows")
    source = (ROOT / "scripts/ci_recovery_guest.sh").read_text()
    # Run exactly the guest's local certificate generation, without its host
    # provisioning or installing a certificate into any system trust store.
    block = source.split("    ci_phase=temporary_tls\n", 1)[1].split(
        "    install -d -m 0755 /etc/letsencrypt", 1
    )[0]
    if omit_ca_usage:
        incomplete = block.replace(
            "        -addext 'keyUsage=critical,keyCertSign,cRLSign' \\\n", ""
        )
        assert incomplete != block
        # The previous CA had neither keyUsage nor pathLenConstraint.
        block = incomplete.replace("CA:TRUE,pathlen:0", "CA:TRUE")
    directory.mkdir()
    (directory / "tls").mkdir(mode=0o700)
    # Directory modes are a separate Unix deployment check; Git Bash's install
    # cannot chmod Windows temporary directories. Certificate commands stay exact.
    block = block.replace('    install -d -m 0700 "$base/tls"\n', "")
    environment = dict(os.environ)
    environment["PATH"] = str(Path(openssl).parent) + os.pathsep + environment["PATH"]
    if os.name == "nt":
        environment["MSYS2_ARG_CONV_EXCL"] = "/CN="
    result = subprocess.run(
        [bash, "-se"],
        input=('base="$PWD"\n' + block).encode(),
        cwd=directory,
        env=environment,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, "Actual guest certificate generation failed"
    return directory / "tls", openssl


@contextmanager
def https_server(certificates):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "7")
            self.end_headers()
            self.wfile.write(b"fixture")

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificates / "server.pem", certificates / "server.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        thread.join(5)
        server.server_close()


def request(port, ca, *, hostname="dev.sudo.kevin.moe"):
    context = ssl.create_default_context(cafile=ca)
    # Strengthen older Python as well; never remove a verification flag.
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
    )
    return opener.open(f"https://{hostname}:{port}/", timeout=5)


def test_actual_guest_certificates_pass_strict_https_and_reject_invalid_trust(
    tmp_path, monkeypatch
):
    fixed, openssl = generate(tmp_path / "fixed")
    wrong, _ = generate(tmp_path / "wrong")
    original, _ = generate(tmp_path / "missing-ca-usage", omit_ca_usage=True)
    resolve = socket.getaddrinfo

    def local_only(host, port, *args, **kwargs):
        assert host in ("dev.sudo.kevin.moe", "wrong.invalid")
        return resolve("127.0.0.1", port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", local_only)
    with https_server(fixed) as port:
        with request(port, fixed / "ca.pem") as response:
            assert response.status == 200 and response.read() == b"fixture"
        for ca, hostname in (
            (wrong / "ca.pem", "dev.sudo.kevin.moe"),
            (fixed / "ca.pem", "wrong.invalid"),
        ):
            with pytest.raises(urllib.error.URLError) as rejected:
                request(port, ca, hostname=hostname)
            assert isinstance(rejected.value.reason, ssl.SSLCertVerificationError)
    with https_server(original) as port:
        with pytest.raises(urllib.error.URLError) as rejected:
            request(port, original / "ca.pem")
        assert isinstance(rejected.value.reason, ssl.SSLCertVerificationError)
        assert rejected.value.reason.verify_code == 92
        assert "key usage" in rejected.value.reason.verify_message.lower()
    verified = subprocess.run(
        [
            openssl,
            "verify",
            "-x509_strict",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            "dev.sudo.kevin.moe",
            "-CAfile",
            str(fixed / "ca.pem"),
            str(fixed / "server.pem"),
        ],
        capture_output=True,
        timeout=10,
    )
    assert verified.returncode == 0, (
        "OpenSSL strict verification rejected the actual guest certificate"
    )


@pytest.mark.parametrize("code", [92, True, -1, "private"])
def test_certificate_failure_diagnostic_exposes_only_bounded_code(code, monkeypatch, capsys):
    certificate_error = ssl.SSLCertVerificationError(1, "private certificate and credentials")
    certificate_error.verify_code = code

    def failed():
        raise urllib.error.URLError(certificate_error)

    monkeypatch.setattr(
        sys, "argv", ["ci_recovery_platform.py", "verify-unstarted", "--commit", "a" * 40]
    )
    monkeypatch.setattr(platform.recovery, "verify_host", lambda *args: None)
    monkeypatch.setattr(platform, "verify_unstarted", failed)
    monkeypatch.setattr(platform.os, "umask", lambda _: 0o077)
    assert platform.main() == 1
    output = capsys.readouterr().out
    assert "private" not in output
    assert json.loads(output)["reason"] == "tls_certificate_verification_failed" + (
        "_92" if type(code) is int and code == 92 else ""
    )
