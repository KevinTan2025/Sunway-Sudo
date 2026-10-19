"""Production maintenance endpoint identity, isolation and activation failures."""

import importlib.util
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import time

import pytest


DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
sys.path.insert(0, str(DEPLOY))
spec = importlib.util.spec_from_file_location("production_web", DEPLOY / "production_web.py")
web = importlib.util.module_from_spec(spec)
spec.loader.exec_module(web)


@pytest.mark.parametrize("guard", ["validate_platform", "mirror_identity"])
def test_identity_refusal_performs_no_writes(tmp_path, monkeypatch, guard):
    monkeypatch.setattr(web, "ROOT", tmp_path)
    monkeypatch.setattr(web.runtime_profile, "validate_platform", lambda: None)
    monkeypatch.setattr(web.runtime_profile, "mirror_identity", lambda: {})

    def refuse():
        raise web.runtime_profile.ProfileError("wrong_host_identity")

    monkeypatch.setattr(web.runtime_profile, guard, refuse)
    with pytest.raises(web.runtime_profile.ProfileError, match="wrong_host_identity"):
        web.apply("prepare-http")
    assert list(tmp_path.iterdir()) == []


def test_maintenance_template_has_no_application_or_package_routes():
    http, tls = web.configurations()
    assert b"listen 443" not in http
    assert b"/.well-known/acme-challenge/" in http
    assert b"return 308 https://sudo.kevin.moe$request_uri;" in http
    assert b"return 503 " in tls and b"ssl_reject_handshake on;" in tls
    for forbidden in (b"proxy_pass", b"sudo-routes", b"/opt/sudo", b"/srv/mirror", b"auth_basic"):
        assert forbidden not in tls


@pytest.fixture
def host(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("Ownership, file modes and symlinks require Linux")
    for name in ("etc/nginx/sites-available", "etc/nginx/sites-enabled", "var/lib"):
        (tmp_path / name).mkdir(parents=True, exist_ok=True)
    uid, gid = tmp_path.stat().st_uid, tmp_path.stat().st_gid
    monkeypatch.setattr(web, "ROOT", tmp_path)
    monkeypatch.setattr(web, "ROOT_UID", uid)
    monkeypatch.setattr(web, "ROOT_GID", gid)
    monkeypatch.setattr(web.runtime_profile, "validate_platform", lambda: None)
    monkeypatch.setattr(
        web.runtime_profile, "mirror_identity", lambda: {"public_ipv4": "89.23.82.43"}
    )

    def bounded_ancestors(path):
        assert path.is_relative_to(tmp_path)
        while True:
            web.directory(path)
            if path == tmp_path:
                break
            path = path.parent

    monkeypatch.setattr(web, "ancestors", bounded_ancestors)
    calls = []
    monkeypatch.setattr(web, "run", lambda arguments: calls.append(arguments) or "")
    return tmp_path, calls


def test_http_then_tls_is_idempotent_and_preserves_other_site(host, monkeypatch):
    root, calls = host
    old = root / "etc/nginx/sites-available/sudo-development"
    old.write_text("unchanged loopback site\n")
    before_umask = os.umask(0o077)
    try:
        assert web.apply("prepare-http")["stage"] == "acme-http"
    finally:
        os.umask(before_umask)
    acme = root / "var/lib/sudo-production/acme"
    assert acme.stat().st_mode & 0o777 == 0o755
    assert web.apply("prepare-http")["result"] == "unchanged"
    monkeypatch.setattr(web, "certificate", lambda: None)
    assert web.apply("enable-tls")["stage"] == "maintenance-tls"
    assert web.apply("enable-tls")["result"] == "unchanged"
    assert web.apply("prepare-http")["stage"] == "maintenance-tls"
    assert old.read_text() == "unchanged loopback site\n"
    assert calls.count(["systemctl", "reload", "nginx"]) == 2


@pytest.mark.parametrize("kind", ["file", "link", "directory", "ancestor", "hardlink"])
def test_unknown_paths_are_never_replaced(host, kind):
    root, calls = host
    site = root / "etc/nginx/sites-available/sudo-production"
    linked = root / "etc/nginx/sites-enabled/sudo-production"
    if kind == "file":
        site.write_bytes(b"unmanaged site\n")
    elif kind == "link":
        linked.symlink_to(root / "unrelated.conf")
    elif kind == "directory":
        (root / "var/lib/sudo-production").mkdir()
    elif kind == "hardlink":
        site.write_bytes(web.configurations()[0])
        os.link(site, site.with_name("unrelated.conf"))
    else:
        original = site.parent
        original.rename(original.with_name("elsewhere"))
        original.symlink_to(original.with_name("elsewhere"), target_is_directory=True)
    before = sorted(str(path) for path in root.rglob("*"))
    with pytest.raises((OSError, web.WebError)):
        web.apply("prepare-http")
    assert sorted(str(path) for path in root.rglob("*")) == before
    assert not calls


@pytest.mark.parametrize("failure", ["syntax", "reload"])
def test_failed_initial_activation_restores_previous_configuration(host, monkeypatch, failure):
    root, calls = host
    tests = 0
    reloads = 0

    def fail_once(arguments):
        nonlocal tests, reloads
        calls.append(arguments)
        if arguments == ["nginx", "-t"]:
            tests += 1
            if failure == "syntax" and tests == 2:
                raise web.WebError("syntax_fixture")
        if arguments == ["systemctl", "reload", "nginx"]:
            reloads += 1
            if failure == "reload" and reloads == 1:
                raise web.WebError("reload_fixture")
        return ""

    monkeypatch.setattr(web, "run", fail_once)
    with pytest.raises(web.WebError, match="activation_failed_configuration_restored"):
        web.apply("prepare-http")
    assert not (root / "etc/nginx/sites-available/sudo-production").exists()
    assert not (root / "etc/nginx/sites-enabled/sudo-production").is_symlink()
    assert not (root / "var/lib/sudo-production").exists()
    assert tests == 3
    assert reloads == (2 if failure == "reload" else 0)


def test_failed_tls_activation_restores_http_without_removing_acme_files(host, monkeypatch):
    root, calls = host
    web.apply("prepare-http")
    token = root / "var/lib/sudo-production/acme/.well-known/acme-challenge/existing"
    token.write_text("keep this challenge")
    monkeypatch.setattr(web, "certificate", lambda: None)
    tests = 0

    def fail_syntax(arguments):
        nonlocal tests
        if arguments == ["nginx", "-t"]:
            tests += 1
            if tests == 2:
                raise web.WebError("syntax_fixture")
        return ""

    monkeypatch.setattr(web, "run", fail_syntax)
    with pytest.raises(web.WebError, match="activation_failed_configuration_restored"):
        web.apply("enable-tls")
    assert (
        root / "etc/nginx/sites-available/sudo-production"
    ).read_bytes() == web.configurations()[0]
    assert token.read_text() == "keep this challenge"


def test_invalid_certificate_is_rejected_before_first_write(host, monkeypatch):
    root, calls = host

    def refuse():
        raise web.WebError("certificate_key_mismatch")

    monkeypatch.setattr(web, "certificate", refuse)
    with pytest.raises(web.WebError, match="certificate_key_mismatch"):
        web.apply("enable-tls")
    assert not (root / "var/lib/sudo-production").exists()
    assert not calls


@pytest.mark.parametrize("failure", ["escaped_link", "readable_key", "key_mismatch", "untrusted"])
def test_certificate_validation_rejects_unsafe_or_invalid_material(host, monkeypatch, failure):
    root, calls = host
    archive = root / "etc/letsencrypt/archive/sudo.kevin.moe"
    live = root / "etc/letsencrypt/live/sudo.kevin.moe"
    archive.mkdir(parents=True)
    live.mkdir(parents=True)
    for name in ("fullchain", "privkey"):
        target = archive / (name + "1.pem")
        target.write_text("fixture material")
        target.chmod(0o600)
        (live / (name + ".pem")).symlink_to(target)
    if failure == "escaped_link":
        (live / "fullchain.pem").unlink()
        (live / "fullchain.pem").symlink_to(archive / "privkey1.pem")
    elif failure == "readable_key":
        (archive / "privkey1.pem").chmod(0o644)

    def openssl(arguments):
        calls.append(arguments)
        assert arguments[0] == "openssl"
        if arguments[1] == "verify" and failure == "untrusted":
            raise web.WebError("command_failed:openssl")
        return arguments[1] if failure == "key_mismatch" else "fixture public key"

    monkeypatch.setattr(web, "run", openssl)
    with pytest.raises(web.WebError):
        web.certificate()
    assert not any("fixture material" in str(arguments) for arguments in calls)


def test_renewal_hook_only_reloads_the_expected_lineage():
    source = (DEPLOY / "production-certbot-renew-hook.sh").read_text()
    assert '${RENEWED_LINEAGE:-}" != /etc/letsencrypt/live/sudo.kevin.moe' in source
    assert source.index("exit 0") < source.index("/usr/sbin/nginx -t")
    assert source.index("/usr/sbin/nginx -t") < source.index("/usr/bin/systemctl reload nginx")
    assert "production_web.py" not in source
    assert "cp " not in source and "install " not in source.lower().split("set -eu")[1]


@pytest.mark.skipif(sys.platform != "linux", reason="Real Nginx requires Linux")
def test_real_nginx_serves_only_acme_redirect_and_tls_maintenance(tmp_path):
    binary = os.environ.get("SUDO_TEST_NGINX")
    if not binary:
        pytest.skip("Set SUDO_TEST_NGINX to exercise the actual maintenance template")
    ports = []
    for _ in range(2):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            ports.append(listener.getsockname()[1])
    certificate = tmp_path / "fixture.pem"
    key = tmp_path / "fixture.key"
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
    acme = tmp_path / "acme"
    challenge = acme / ".well-known/acme-challenge/token"
    challenge.parent.mkdir(parents=True)
    challenge.write_text("challenge fixture")
    template = web.configurations()[1].decode()
    for port, replacement in zip((80, 443), ports, strict=True):
        template = template.replace(f"listen {port} ", f"listen 127.0.0.1:{replacement} ")
        template = template.replace(f"listen {port};", f"listen 127.0.0.1:{replacement};")
        template = "\n".join(
            line for line in template.splitlines() if f"listen [::]:{port}" not in line
        )
    template = template.replace("/var/lib/sudo-production/acme", str(acme))
    template = template.replace(
        "/etc/letsencrypt/live/sudo.kevin.moe/fullchain.pem", str(certificate)
    )
    template = template.replace("/etc/letsencrypt/live/sudo.kevin.moe/privkey.pem", str(key))
    config = tmp_path / "nginx.conf"
    config.write_text(
        f'daemon off; master_process off; pid "{tmp_path / "nginx.pid"}";\n'
        f'error_log "{tmp_path / "nginx.log"}" notice;\nevents {{ worker_connections 32; }}\n'
        f'http {{ client_body_temp_path "{tmp_path / "body"}"; {template}\n}}\n'
    )
    process = subprocess.Popen(
        [binary, "-p", str(tmp_path) + "/", "-c", str(config)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    def request(path, *, tls=False):
        connection = socket.create_connection(("127.0.0.1", ports[int(tls)]), timeout=3)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection = context.wrap_socket(connection, server_hostname="sudo.kevin.moe")
        with connection:
            connection.sendall(
                f"GET {path} HTTP/1.1\r\nHost: sudo.kevin.moe\r\nConnection: close\r\n\r\n".encode()
            )
            response = b""
            while chunk := connection.recv(4096):
                response += chunk
            return response

    try:
        deadline = time.monotonic() + 10
        while True:
            assert process.poll() is None, "Nginx rejected the maintenance template"
            try:
                with socket.create_connection(("127.0.0.1", ports[0]), timeout=0.2):
                    break
            except OSError:
                assert time.monotonic() < deadline
                time.sleep(0.05)
        assert b"200 OK" in request("/.well-known/acme-challenge/token")
        assert b"308 Permanent Redirect" in request("/debian/")
        for path in ("/", "/api/modules", "/debian/", "/iso/"):
            response = request(path, tls=True)
            assert b"503 Service Temporarily Unavailable" in response
            assert b"X-SUDO-Stage: maintenance" in response
            assert b"not ready for downloads" in response
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", ports[1]), timeout=3) as connection:
            with pytest.raises(ssl.SSLError):
                context.wrap_socket(connection, server_hostname="unrecognized.invalid")
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGQUIT)
            process.wait(timeout=10)
