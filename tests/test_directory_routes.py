"""Verify authenticated directory HTML and unchanged file routing with Nginx."""

import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"


@contextmanager
def server(tmp_path, binary):
    forwarded = []

    class Cache(BaseHTTPRequestHandler):
        def do_GET(self):
            forwarded.append((self.path, self.headers.get("Authorization")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"package-fixture")

        def log_message(self, *args):
            pass

    cache = ThreadingHTTPServer(("127.0.0.1", 0), Cache)
    thread = threading.Thread(target=cache.serve_forever, daemon=True)
    thread.start()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    (tmp_path / "index.html").write_text("directory-application-fixture")
    password = "{SHA}" + base64.b64encode(hashlib.sha1(b"fixture-password").digest()).decode()
    (tmp_path / "auth").write_text("fixture:" + password + "\n")
    proxy = (
        (DEPLOY / "apt-nginx-proxy.conf")
        .read_text()
        .replace("127.0.0.1:3142", f"127.0.0.1:{cache.server_port}")
    )
    proxy = proxy.replace("/var/log/sudo-downloads/apt.log", str(tmp_path / "apt.log"))
    (tmp_path / "proxy.conf").write_text(proxy)
    apt = (
        (DEPLOY / "apt-nginx-server.conf")
        .read_text()
        .replace("/etc/nginx/snippets/sudo-apt-proxy.conf", str(tmp_path / "proxy.conf"))
    )
    iso = (
        (DEPLOY / "iso-nginx.conf")
        .read_text()
        .replace("/srv/mirror/published", str(tmp_path / "published"))
    )
    iso = iso.replace("/var/log/sudo-downloads/iso.log", str(tmp_path / "iso.log"))
    maps = (DEPLOY / "apt-nginx-http.conf").read_text().split("# Health checks", 1)[0]
    main = (DEPLOY / "nginx-development.conf").read_text()
    files = re.search(r"    location = /files/ \{.*?\n    \}", main, re.S)
    assert files
    temporary_paths = "\n".join(
        f'{name}_temp_path "{tmp_path / name}";'
        for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    )
    config = tmp_path / "nginx.conf"
    config.write_text(f'''daemon off;
master_process off;
pid "{tmp_path / "nginx.pid"}";
error_log "{tmp_path / "startup.log"}" notice;
events {{ worker_connections 64; }}
http {{
    {maps}
    {temporary_paths}
    server {{
        listen 127.0.0.1:{port};
        root "{tmp_path}";
        auth_basic "Directory fixture";
        auth_basic_user_file "{tmp_path / "auth"}";
        error_log /dev/null warn;
        access_log "{tmp_path / "web.log"}" sudo_download;
        {apt}
        {iso}
        {files[0]}
        location / {{ try_files $uri =404; }}
        location ~ /\\. {{ deny all; }}
    }}
}}
''')
    launcher = (tmp_path / "launcher.log").open("wb")
    process = subprocess.Popen(
        [binary, "-p", str(tmp_path) + "/", "-c", str(config)],
        stdout=launcher,
        stderr=subprocess.STDOUT,
    )
    try:
        for _ in range(100):
            assert process.poll() is None, (tmp_path / "launcher.log").read_text()
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.fail("Isolated directory Nginx did not start")
        yield port, forwarded
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGQUIT)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        launcher.close()
        cache.shutdown()
        cache.server_close()
        thread.join(timeout=5)


@pytest.mark.skipif(sys.platform != "linux", reason="Real directory routing requires Linux Nginx")
def test_directories_require_login_without_opening_package_proxy_or_iso_staging(tmp_path):
    binary = os.environ.get("SUDO_TEST_NGINX")
    if not binary:
        pytest.skip("Set SUDO_TEST_NGINX to exercise directory routes")
    assert Path(binary).is_absolute() and Path(binary).is_file()
    with server(tmp_path, binary) as (port, forwarded):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def get(path, *, authenticated=True, method="GET"):
            headers = {}
            if authenticated:
                headers["Authorization"] = (
                    "Basic " + base64.b64encode(b"fixture:fixture-password").decode()
                )
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}" + path, headers=headers, method=method
            )
            try:
                response = opener.open(request, timeout=5)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                return response.status, response.read(65536)

        for directory in (
            "/files/",
            "/debian/",
            "/debian/dists/trixie/main/binary-amd64/",
            "/ubuntu/",
            "/ubuntu-security/dists/jammy-security/",
            "/debian-security/",
            "/iso/",
            "/iso/releases/ubuntu-22.04-server-amd64/",
        ):
            assert get(directory, authenticated=False)[0] == 401
            assert get(directory) == (200, b"directory-application-fixture")
            assert get(directory, method="HEAD") == (200, b"")
        assert not forwarded
        assert not (tmp_path / "apt.log").read_bytes()
        assert not (tmp_path / "iso.log").read_bytes()
        file = "/debian/dists/trixie/InRelease"
        assert get(file, authenticated=False)[0] == 401
        assert not forwarded
        assert get(file) == (200, b"package-fixture")
        assert forwarded == [(file, None)]
        for rejected in (
            "/debian/dists/sid/InRelease",
            "/debian/dists/trixie/main/binary-arm64/Packages.xz",
            "/iso/staging/private.iso",
            "/iso/releases/arbitrary.iso",
        ):
            assert get(rejected)[0] == 404
        for rejected in ("/debian/?q=1", "/debian/%2fdists/", "/iso/%2ereleases/"):
            assert get(rejected)[0] in (400, 403)
        assert get("/debian/", method="POST")[0] == 405
        assert len(forwarded) == 1
