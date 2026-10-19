from contextlib import contextmanager
from dataclasses import replace
from functools import partial
from hashlib import sha256
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import subprocess
from threading import Thread
import time

import pytest

from sudo_mirror.iso.config import IsoSettings

RELEASE = "ubuntu-24.04-server-amd64"
FILENAME = "ubuntu-24.04.5-live-server-amd64.iso"


def binary(name):
    path = shutil.which(name)
    fallback = Path("C:/Program Files/Git/usr/bin") / (name + ".exe")
    if not path and fallback.exists():
        path = str(fallback)
    if not path:
        pytest.skip(f"Real {name} binary is required for signing fixtures")
    return path


@contextmanager
def signed_source(tmp_path, *, enabled=True, transfer_delay=0):
    home = tmp_path / "signing"
    home.mkdir(mode=0o700)
    gpg = binary("gpg")
    args = [gpg, "--homedir", ".", "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
    subprocess.run(
        [*args, "--quick-generate-key", "SUDO Fixture <fixture@invalid>", "ed25519", "sign", "0"],
        cwd=home,
        capture_output=True,
        check=True,
        timeout=30,
    )
    listing = subprocess.run(
        [*args, "--with-colons", "--list-keys"], cwd=home, capture_output=True, check=True
    ).stdout.decode()
    fingerprint = next(
        line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")
    )
    keyring = tmp_path / "fixture-keyring.gpg"
    keyring.write_bytes(
        subprocess.run(
            [*args, "--export", fingerprint], cwd=home, capture_output=True, check=True
        ).stdout
    )
    source = tmp_path / "source"
    source.mkdir()
    payload = b"isolated signed ISO fixture\n" * 2048
    (source / FILENAME).write_bytes(payload)

    def sign(data=None):
        if data is not None:
            (source / FILENAME).write_bytes(data)
        manifest = (
            sha256((source / FILENAME).read_bytes()).hexdigest() + " *" + FILENAME + "\n"
        ).encode()
        (source / "SHA256SUMS").write_bytes(manifest)
        signature = subprocess.run(
            [*args, "--yes", "--digest-algo", "SHA256", "--output", "-", "--detach-sign"],
            cwd=home,
            input=manifest,
            capture_output=True,
            check=True,
            timeout=30,
        ).stdout
        (source / "SHA256SUMS.gpg").write_bytes(signature)
        return manifest

    sign()
    requests = []
    iso_http = {"unavailable": False, "responses": []}

    class Handler(SimpleHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            requests.append(("GET", self.path))
            if self.path == "/" + FILENAME:
                if iso_http["unavailable"]:
                    iso_http["responses"].append(503)
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                iso_http["responses"].append(200)
            if transfer_delay and self.path == "/" + FILENAME:
                data = (source / FILENAME).read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    for offset in range(0, len(data), 1024):
                        self.wfile.write(data[offset : offset + 1024])
                        self.wfile.flush()
                        time.sleep(transfer_delay)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            super().do_GET()

        def do_HEAD(self):
            requests.append(("HEAD", self.path))
            super().do_HEAD()

    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(source)))
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    settings = IsoSettings(
        staging_root=tmp_path / "staging",
        published_root=tmp_path / "published",
        lock_root=tmp_path / "locks",
        keyrings={"Ubuntu": keyring, "Debian": keyring},
        fingerprints={"Ubuntu": (fingerprint,), "Debian": (fingerprint,)},
        public_base_url="https://mirror.example",
        fixture=True,
        gpgv_binary=binary("gpgv"),
        enabled_transfers=(RELEASE,) if enabled else (),
        fixture_sources={RELEASE: f"http://127.0.0.1:{server.server_port}/"},
        min_free_bytes=0,
        max_iso_bytes=1024 * 1024,
        max_staging_bytes=4 * 1024 * 1024,
        timeout_seconds=30,
        heartbeat_seconds=1,
        lease_seconds=30,
    )
    try:
        yield {
            "settings": settings,
            "source": source,
            "sign": sign,
            "requests": requests,
            "iso_http": iso_http,
            "fingerprint": fingerprint,
            "payload": payload,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        subprocess.run(
            [
                str(Path(gpg).with_name("gpgconf.exe" if Path(gpg).suffix else "gpgconf")),
                "--homedir",
                ".",
                "--kill",
                "gpg-agent",
            ],
            cwd=home,
            capture_output=True,
            timeout=10,
        )
