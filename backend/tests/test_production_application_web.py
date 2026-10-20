"""Public production routes, operator authentication and activation rollback."""

import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest


DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
sys.path.insert(0, str(DEPLOY))
spec = importlib.util.spec_from_file_location(
    "production_application_web", DEPLOY / "production_application_web.py"
)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
COMMIT = "b" * 40
NOTICE_CONTENT = b"SUDO dependency notices\nPreserved fixture license text.\n"


def test_wrong_host_is_refused_before_any_application_write(tmp_path, monkeypatch):
    monkeypatch.setattr(app.web, "ROOT", tmp_path)

    def refuse():
        raise app.runtime_profile.ProfileError("wrong_production_host")

    monkeypatch.setattr(app.runtime_profile, "validate_platform", refuse)
    with pytest.raises(app.runtime_profile.ProfileError, match="wrong_production_host"):
        app.apply("activate", COMMIT)
    assert list(tmp_path.iterdir()) == []


@pytest.fixture
def foundation(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("Transactional file and symlink checks require Linux")
    web = app.web
    monkeypatch.setattr(web, "ROOT", tmp_path)
    monkeypatch.setattr(web, "ROOT_UID", tmp_path.stat().st_uid)
    monkeypatch.setattr(web, "ROOT_GID", tmp_path.stat().st_gid)
    monkeypatch.setattr(app.runtime_profile, "validate_platform", lambda: None)
    monkeypatch.setattr(app.runtime_profile, "mirror_identity", lambda: {})
    monkeypatch.setattr(web, "certificate", lambda: None)
    monkeypatch.setattr(app, "application_ready", lambda commit: None)
    for name in ("etc/nginx/sites-available", "etc/nginx/sites-enabled", "var/lib/sudo-production"):
        (tmp_path / name).mkdir(parents=True)

    def ancestors(path):
        while path.is_relative_to(tmp_path):
            web.directory(path)
            if path == tmp_path:
                break
            path = path.parent

    monkeypatch.setattr(web, "ancestors", ancestors)
    marker = tmp_path / "var/lib/sudo-production/.managed"
    marker.write_bytes(web.MARKER)
    marker.chmod(0o600)
    site = tmp_path / "etc/nginx/sites-available/sudo-production"
    site.write_bytes(web.configurations()[1])
    (tmp_path / "etc/nginx/sites-enabled/sudo-production").symlink_to(site)
    calls = []
    monkeypatch.setattr(web, "run", lambda arguments: calls.append(arguments) or "")
    return site, calls


def test_activation_is_idempotent_and_maintenance_does_not_need_a_running_app(
    foundation, monkeypatch
):
    site, calls = foundation
    assert app.apply("activate", COMMIT)["result"] == "changed"
    assert site.read_bytes() == app.TEMPLATE.read_bytes()
    assert app.apply("activate", COMMIT)["result"] == "unchanged"

    def unavailable(commit):
        raise AssertionError("Maintenance must not require API availability")

    monkeypatch.setattr(app, "application_ready", unavailable)
    assert app.apply("maintenance")["result"] == "changed"
    assert site.read_bytes() == app.web.configurations()[1]
    assert calls.count(["systemctl", "reload", "nginx"]) == 2


@pytest.mark.parametrize("failure", ["syntax", "reload", "unready", "unmanaged"])
def test_activation_failure_retains_the_previous_site(foundation, monkeypatch, failure):
    site, calls = foundation
    if failure == "unmanaged":
        site.write_bytes(b"Unrelated site; must preserve.\n")
    previous = site.read_bytes()
    tests = reloads = 0

    def run(arguments):
        nonlocal tests, reloads
        calls.append(arguments)
        if arguments == ["nginx", "-t"]:
            tests += 1
            if failure == "syntax" and tests == 2:
                raise app.web.WebError("fixture_syntax_error")
        if arguments == ["systemctl", "reload", "nginx"]:
            reloads += 1
            if failure == "reload" and reloads == 1:
                raise app.web.WebError("fixture_reload_error")
        return ""

    monkeypatch.setattr(app.web, "run", run)
    if failure == "unready":

        def refuse(commit):
            raise app.web.WebError("production_running_release_mismatch")

        monkeypatch.setattr(app, "application_ready", refuse)
    with pytest.raises(app.web.WebError):
        app.apply("activate", COMMIT)
    assert site.read_bytes() == previous
    assert reloads == (2 if failure == "reload" else 0)


@pytest.mark.parametrize("failure", [None, "environment", "version", "include", "auth"])
def test_actual_application_preflight_checks_the_production_artifact_and_boundaries(
    tmp_path, monkeypatch, failure
):
    if os.name != "posix":
        pytest.skip("Root-owned deployment fixtures require Linux")
    import grp
    import pwd

    uid, gid = tmp_path.stat().st_uid, tmp_path.stat().st_gid
    monkeypatch.setattr(app.web, "ROOT", tmp_path)
    monkeypatch.setattr(app.web, "ROOT_UID", uid)
    monkeypatch.setattr(app.web, "ROOT_GID", gid)
    monkeypatch.setattr(app.runtime_profile, "ROOT_UID", uid)
    monkeypatch.setattr(app.runtime_profile, "ROOT_GID", gid)
    monkeypatch.setattr(grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=gid))
    monkeypatch.setattr(pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=uid))
    releases = []
    monkeypatch.setattr(
        app.runtime_profile, "managed_release", lambda commit: releases.append(commit)
    )

    def ancestors(path):
        while path.is_relative_to(tmp_path):
            app.web.directory(path)
            if path == tmp_path:
                break
            path = path.parent

    monkeypatch.setattr(app.web, "ancestors", ancestors)
    monkeypatch.setattr(app.web, "run", lambda args: "")
    for target, source in app.INCLUDES.items():
        path = tmp_path / target
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((DEPLOY / source).read_bytes())
    config = tmp_path / "etc/sudo-mirror/app.env"
    config.parent.mkdir(parents=True)
    config.write_text(
        "SUDO_ENVIRONMENT=production\nSUDO_PUBLIC_BASE_URL=https://sudo.kevin.moe\nSUDO_TRUST_PROXY_AUTH=1\nSUDO_DB_PATH=/var/lib/sudo-mirror/state.sqlite3\n"
    )
    config.chmod(0o640)
    auth = tmp_path / "etc/nginx/sudo-production.htpasswd"
    auth.write_text("kevin:$2y$12$" + "a" * 53 + "\n")
    auth.chmod(0o640)
    access = tmp_path / "var/log/sudo-production/access.log"
    access.parent.mkdir(parents=True)
    access.write_text("preserved log fixture\n")
    access.chmod(0o640)
    if failure == "environment":
        config.write_text(config.read_text().replace("=production", "=development"))
    elif failure == "include":
        (tmp_path / "etc/nginx/sudo-routes/apt.conf").write_text("unreviewed include")
    elif failure == "auth":
        auth.chmod(0o644)

    @contextmanager
    def response(url, timeout):
        value = (
            {"status": "ready"}
            if url.endswith("/readyz")
            else {
                "environment": "production",
                "commit": ("c" * 40 if failure == "version" else COMMIT),
            }
        )
        yield SimpleNamespace(status=200, read=lambda count: json.dumps(value).encode())

    monkeypatch.setattr(
        app.urllib.request, "build_opener", lambda *args: SimpleNamespace(open=response)
    )
    if failure:
        with pytest.raises(app.web.WebError):
            app.application_ready(COMMIT)
    else:
        app.application_ready(COMMIT)
    assert releases == [COMMIT]
    assert access.read_text() == "preserved log fixture\n"


@contextmanager
def nginx_application(tmp_path, binary):
    forwarded = []

    class Upstream(BaseHTTPRequestHandler):
        def respond(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""
            forwarded.append((self.command, self.path, dict(self.headers), body))
            content = json.dumps({"path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(content)

        do_GET = do_HEAD = do_POST = respond

        def log_message(self, *args):
            pass

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()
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
            "/CN=sudo.kevin.moe",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ],
        check=True,
        capture_output=True,
        timeout=20,
    )
    frontend = tmp_path / "frontend"
    (frontend / "alerts").mkdir(parents=True)
    (frontend / "index.html").write_text("public frontend fixture")
    (frontend / "alerts/index.html").write_text("alert frontend fixture")
    (frontend / "third-party-notices.txt").write_bytes(NOTICE_CONTENT)
    # Even a private file accidentally added to the frontend has no matching route.
    (frontend / "app.env").write_text("must never be served")
    (frontend / "private.txt").write_text("must never be served")
    (frontend / "third-party-notices.txt.bak").write_text("must never be served")
    revision = "a" * 64 + "-" + "b" * 12
    iso = (
        tmp_path
        / "published/releases/ubuntu-24.04-server-amd64/versions"
        / revision
        / "fixture.iso"
    )
    iso.parent.mkdir(parents=True)
    iso.write_bytes(b"verified-fixture-payload")
    (tmp_path / "auth").write_text(
        "kevin:{SHA}" + base64.b64encode(hashlib.sha1(b"fixture-password").digest()).decode() + "\n"
    )
    proxy = (
        (DEPLOY / "apt-nginx-proxy.conf")
        .read_text()
        .replace("127.0.0.1:3142", f"127.0.0.1:{upstream.server_port}")
        .replace("/var/log/sudo-downloads/apt.log", str(tmp_path / "apt.log"))
    )
    (tmp_path / "proxy.conf").write_text(proxy)
    apt = (
        (DEPLOY / "apt-nginx-server.conf")
        .read_text()
        .replace("/etc/nginx/snippets/sudo-apt-proxy.conf", str(tmp_path / "proxy.conf"))
    )
    iso_routes = (
        (DEPLOY / "iso-nginx.conf")
        .read_text()
        .replace("/srv/mirror/published", str(tmp_path / "published"))
        .replace("/var/log/sudo-downloads/iso.log", str(tmp_path / "iso.log"))
    )
    maps = (DEPLOY / "apt-nginx-http.conf").read_text().split("# Health checks", 1)[0]
    site = app.TEMPLATE.read_text()
    site = site.replace("include /etc/nginx/sudo-routes/apt.conf;", apt)
    site = site.replace("include /etc/nginx/sudo-routes/iso.conf;", iso_routes)
    substitutions = {
        "/opt/sudo/current/frontend": str(frontend),
        "/etc/nginx/sudo-production.htpasswd": str(tmp_path / "auth"),
        "/var/log/sudo-production/access.log": str(tmp_path / "access.log"),
        "/etc/letsencrypt/live/sudo.kevin.moe/fullchain.pem": str(certificate),
        "/etc/letsencrypt/live/sudo.kevin.moe/privkey.pem": str(key),
        "127.0.0.1:8000": f"127.0.0.1:{upstream.server_port}",
    }
    for original, replacement in substitutions.items():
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
        f'daemon off; master_process off; pid "{tmp_path / "nginx.pid"}"; error_log "{tmp_path / "nginx.log"}" notice; events {{ worker_connections 64; }} http {{ {maps}\n{temporary}\n{site}\n}}'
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
                with socket.create_connection(("127.0.0.1", ports[1]), timeout=0.2):
                    break
            except OSError:
                assert time.monotonic() < deadline
                time.sleep(0.05)
        yield ports[1], forwarded, "/iso/" + iso.relative_to(tmp_path / "published").as_posix()
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGQUIT)
            process.wait(timeout=10)
        upstream.shutdown()
        upstream.server_close()
        thread.join(timeout=5)


@pytest.mark.skipif(sys.platform != "linux", reason="Real Nginx auth requires Linux")
def test_public_reads_operator_auth_forged_headers_private_paths_and_iso_ranges(tmp_path):
    binary = os.environ.get("SUDO_TEST_NGINX")
    if not binary:
        pytest.skip("Set SUDO_TEST_NGINX for actual production boundary validation")
    import http.client

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    # Connect to the isolated port with the production SNI and Host, without DNS.
    class Connection(http.client.HTTPSConnection):
        def connect(self):
            raw = socket.create_connection(("127.0.0.1", self.port), timeout=3)
            self.sock = context.wrap_socket(raw, server_hostname="sudo.kevin.moe")

    with nginx_application(tmp_path, binary) as (port, forwarded, iso):

        def request(path, *, method="GET", headers=None, body=None):
            connection = Connection("sudo.kevin.moe", port, timeout=3, context=context)
            connection.request(
                method, path, body=body, headers={"Host": "sudo.kevin.moe", **(headers or {})}
            )
            response = connection.getresponse()
            result = response.status, dict(response.getheaders()), response.read()
            connection.close()
            return result

        assert request("/")[0] == 200
        assert request("/alerts/")[0] == 200
        assert request("/debian/")[0] == 200
        status, headers, body = request("/third-party-notices.txt")
        assert status == 200 and body == NOTICE_CONTENT
        assert headers["Content-Type"] == "text/plain"
        assert headers["X-Content-Type-Options"] == "nosniff"
        status, headers, body = request("/third-party-notices.txt", method="HEAD")
        assert status == 200 and body == b""
        assert headers["Content-Length"] == str(len(NOTICE_CONTENT))
        assert request("/third-party-notices.txt", method="POST", body="{}")[0] == 405
        assert forwarded == []
        assert request("/api/v1/status", method="HEAD")[0] == 200
        assert request("/api/v1/browse?path=%2Fdebian%2F")[0] == 200
        # The independent status collector reads application readiness from outside.
        status, _, body = request("/readyz")
        assert status == 200 and json.loads(body) == {"path": "/readyz"}
        assert request("/readyz", method="HEAD")[0] == 200
        assert request("/readyz", method="POST", body="{}")[0] == 405
        assert request("/debian/dists/trixie/InRelease")[0] == 200
        assert request(iso)[2] == b"verified-fixture-payload"
        assert request(iso, method="HEAD")[2] == b""
        assert request(iso, headers={"Range": "bytes=0-7"})[0::2] == (206, b"verified")
        for path in (
            "/app.env",
            "/private.txt",
            "/third-party-notices.txt.bak",
            "/staging/fixture.iso",
            "/iso/staging/fixture.iso",
            "/acng-report.html",
            "/metrics",
            "/api/v1/unknown",
            "/healthz",
            "/readyz/extra",
            "/operator/private",
        ):
            assert request(path)[0] == 404
        assert request("/operator/alerts/")[0] == 401
        with pytest.raises(http.client.RemoteDisconnected):
            request("/", headers={"Host": "unknown.invalid"})
        with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
            with pytest.raises(ssl.SSLError):
                context.wrap_socket(connection, server_hostname="unknown.invalid")
        authentication = "Basic " + base64.b64encode(b"kevin:fixture-password").decode()
        assert request("/operator/alerts/", headers={"Authorization": authentication})[0] == 200
        forged = {
            "Authorization": authentication,
            "X-SUDO-Authenticated-User": "kevin",
            "X-Forwarded-For": "203.0.113.99",
            "X-Remote-User": "kevin",
            "Forwarded": "for=203.0.113.99",
        }
        assert request("/api/v1/alerts", headers=forged)[0] == 200
        upstream_headers = {key.lower(): value for key, value in forwarded[-1][2].items()}
        assert all(
            name not in upstream_headers
            for name in (
                "authorization",
                "x-sudo-authenticated-user",
                "x-forwarded-for",
                "x-remote-user",
                "forwarded",
            )
        )
        before = len(forwarded)
        assert request("/api/v1/alerts", method="POST", headers=forged, body="{}")[0] == 405
        assert (
            request("/api/v1/alerts/4/acknowledge", method="POST", headers=forged, body="{}")[0]
            == 404
        )
        target = "/operator/api/v1/alerts/4/acknowledge"
        write_headers = {
            "Origin": "https://sudo.kevin.moe",
            "Content-Type": "application/json",
            "X-SUDO-Request": "acknowledge-alert",
        }
        assert request(target, method="POST", headers=write_headers, body="{}")[0] == 401
        assert (
            request(
                target,
                method="POST",
                headers={
                    **write_headers,
                    "Authorization": "Basic " + base64.b64encode(b"kevin:wrong-password").decode(),
                },
                body="{}",
            )[0]
            == 401
        )
        for changed in (
            {"Origin": "https://attacker.invalid"},
            {"Content-Type": "text/plain"},
            {"X-SUDO-Request": ""},
        ):
            assert (
                request(
                    target,
                    method="POST",
                    headers={**write_headers, "Authorization": authentication, **changed},
                    body="{}",
                )[0]
                == 403
            )
        assert len(forwarded) == before
        assert (
            request(target, method="POST", headers={**write_headers, **forged}, body="{}")[0] == 200
        )
        method, path, headers, body = forwarded[-1]
        assert method == "POST" and path == "/api/v1/alerts/4/acknowledge" and body == b"{}"
        normalized = {key.lower(): value for key, value in headers.items()}
        assert normalized["x-sudo-authenticated-user"] == "kevin"
        assert "authorization" not in normalized and "x-forwarded-for" not in normalized
        log = (tmp_path / "access.log").read_text()
        assert "203.0.113.99" not in log and "acknowledge" not in log and "kevin" not in log
