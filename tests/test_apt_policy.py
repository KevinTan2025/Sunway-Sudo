"""Exercise the actual Nginx allowlist patterns against legitimate and hostile URLs."""

import importlib.util
import json
from pathlib import Path
import re
from urllib.parse import unquote

import pytest

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
CONFIG = (DEPLOY / "apt-nginx-http.conf").read_text()


def patterns(variable):
    block = CONFIG.split(f"${variable} {{", 1)[1].split("\n}", 1)[0]
    expressions = []
    for line in block.splitlines():
        match = re.fullmatch(r'\s*(".*")\s+1;', line)
        if match:
            expression = json.loads(match[1])
            insensitive = expression.startswith("~*")
            expressions.append(
                re.compile(expression[2 if insensitive else 1 :], re.I if insensitive else 0)
            )
    assert expressions
    return expressions


def allowed(request):
    if "?" in request or "#" in request:
        return False
    if any(pattern.search(request) for pattern in patterns("sudo_apt_unsafe_uri")):
        return False
    uri = unquote(request)
    return any(pattern.search(uri) for pattern in patterns("sudo_apt_scope")) and any(
        pattern.search(uri) for pattern in patterns("sudo_apt_allowed")
    )


@pytest.mark.parametrize(
    "route,suite",
    [
        ("ubuntu", "jammy"),
        ("ubuntu", "noble"),
        ("ubuntu", "resolute"),
        ("ubuntu-security", "jammy-security"),
        ("ubuntu-security", "noble-security"),
        ("ubuntu-security", "resolute-security"),
        ("debian", "bullseye"),
        ("debian", "bookworm"),
        ("debian", "trixie"),
        ("debian-security", "bullseye-security"),
        ("debian-security", "bookworm-security"),
        ("debian-security", "trixie-security"),
    ],
)
def test_supported_metadata_and_by_hash_are_reachable(route, suite):
    prefix = f"/{route}/dists/{suite}"
    assert allowed(prefix + "/InRelease")
    assert allowed(prefix + "/Release.gpg")
    assert allowed(prefix + "/main/binary-amd64/Packages.xz")
    assert allowed(prefix + "/main/binary-amd64/by-hash/SHA256/" + "a" * 64)
    assert allowed(prefix + "/main/source/Sources.xz")
    assert allowed(prefix + "/main/source/by-hash/SHA512/" + "b" * 128)
    assert allowed(prefix + "/main/binary-amd64/Packages.diff/Index")


@pytest.mark.parametrize(
    "url_path",
    [
        "/debian/pool/main/h/hello/hello_2.10-5_amd64.deb",
        "/debian/pool/main/d/debian-keyring/debian-keyring_2026.03.25_all.deb",
        "/debian-security/pool/updates/main/c/curl/curl_7.88.1_amd64.deb",
        "/ubuntu/pool/main/a/apt/apt_2.4.14_amd64.deb",
        "/ubuntu-security/pool/main/u/ubuntu-keyring/ubuntu-keyring_2026.08.18_all.deb",
        "/ubuntu/dists/noble-updates/universe/i18n/Translation-en.xz",
        "/ubuntu/dists/resolute/main/cnf/Commands-amd64.xz",
        "/ubuntu/dists/jammy/main/dep11/Components-amd64.yml.xz",
        "/debian/dists/bookworm/main/binary-amd64/Packages.diff/2026-10-02-0000.00.gz",
        "/debian/dists/bookworm/main/binary-amd64/Packages.diff/by-hash/SHA256/" + "a" * 64,
    ],
)
def test_normal_apt_download_paths_are_allowed(url_path):
    assert allowed(url_path)


@pytest.mark.parametrize(
    "url_path",
    [
        "/acng-report.html",
        "/ubuntu/acng-report.html",
        "/https://example.org/file.deb",
        "/ubuntu/HTTPS///example.org/package.deb",
        "/ubuntu/dists/focal/InRelease",
        "/debian/dists/sid/InRelease",
        "/debian/dists/testing/InRelease",
        "/ubuntu/dists/noble-backports/InRelease",
        "/debian/dists/bookworm/main/binary-arm64/Packages.xz",
        "/ubuntu/dists/resolute/main/binary-amd64v3/Packages.xz",
        "/debian/pool/main/h/hello/hello_2.10-5_arm64.deb",
        "/debian/pool/main/h/hello/hello_2.10.orig.tar.gz",
        "/debian/pool/main/h/hello/hello_2.10-5.dsc",
        "/debian/pool/main/h/hello/hello_2.10-5_amd64.udeb",
        "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA256/" + "a" * 65,
        "/debian/dists/bookworm/main/binary-amd64/by-hash/SHA512/" + "b" * 64,
        "/debian/dists/bookworm/../../acng-report.html",
        "/debian/dists/bookworm/%2e%2e/%2e%2e/acng-report.html",
        "/debian/dists/bookworm/%252e%252e/acng-report.html",
        "/debian//dists/bookworm/InRelease",
        "/debian%2fdists/bookworm/InRelease",
        "/debian/dists/bookworm/InRelease?url=https://example.org/",
        "/ubuntu/dists/bookworm/InRelease",
        "/ubuntu-security/dists/noble/InRelease",
        "/ubuntu/dists/noble-security/main/i18n/Translation-en.xz",
        "/debian-security/dists/bookworm/main/i18n/Translation-en.xz",
    ],
)
def test_unapproved_content_and_request_ambiguity_are_rejected(url_path):
    assert not allowed(url_path)


def test_proxy_does_not_forward_client_credentials_or_identity():
    config = (DEPLOY / "apt-nginx-proxy.conf").read_text()
    for name in (
        "Authorization",
        "Proxy-Authorization",
        "Cookie",
        "X-Forwarded-For",
        "X-Real-IP",
        "Forwarded",
    ):
        assert f'proxy_set_header {name} "";' in config
    assert "proxy_pass http://127.0.0.1:3142$uri;" in config
    assert "proxy_cache off;" in config and "proxy_buffering off;" in config


def test_official_probe_inventory_covers_all_base_updates_and_security_suites():
    spec = importlib.util.spec_from_file_location("apt_probe", DEPLOY / "apt-probe-upstreams.py")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    pairs = list(probe.endpoints())
    assert len(pairs) == len(set(pairs)) == 18
    for route, suite in pairs:
        assert allowed(f"/{route}/dists/{suite}/InRelease")
