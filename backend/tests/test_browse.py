from concurrent.futures import ThreadPoolExecutor
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
import ssl
from threading import Event, Thread
import time

from fastapi.testclient import TestClient
import pytest

from sudo_mirror import browse
from sudo_mirror.api import create_app
from sudo_mirror.config import Settings
from sudo_mirror.database import transaction
from sudo_mirror.monitor import Monitor
from sudo_mirror.queue import Queue


def index(rows):
    return (
        "<html><title>Index of /repository/</title><table>"
        + "".join(
            f'<tr><td><a href="{href}">Untrusted label</a></td><td>{date}</td><td>{size}</td></tr>'
            for href, date, size in rows
        )
        + "</table></html>"
    ).encode()


def parse(path, rows):
    parser = browse.DirectoryParser(path)
    parser.feed(index(rows).decode())
    parser.finish()
    return list(parser.items.values())


@pytest.mark.parametrize(
    "path",
    [
        "debian/",
        "/debian",
        "//debian/",
        "/debian/../",
        "/debian/./",
        "/debian/%2e%2e/",
        "/debian/%252f/",
        "/debian/a\\b/",
        "/debian/\n/",
        "/debian/?url=x/",
        "/debian/#x/",
        "/debian/https://evil/",
        "/debian/é/",
        "/debian/has space/",
    ],
)
def test_invalid_canonical_paths_never_fetch(db_path, path, monkeypatch):
    monkeypatch.setattr(browse, "fetch", lambda _: pytest.fail("invalid path fetched"))
    with TestClient(create_app(Settings(db_path))) as client:
        result = client.get("/api/v1/browse", params={"path": path})
    assert result.status_code == 400


@pytest.mark.parametrize(
    "path",
    [
        "/debian/dists/sid/",
        "/ubuntu/dists/focal/",
        "/debian/dists/trixie/main/binary-arm64/",
        "/debian/dists/trixie/main/binary-amd64v3/",
        "/ubuntu-security/dists/noble/",
        "/ubuntu/dists/noble-security/",
        "/debian/pool/evil/",
        "/evil/",
        "/debian/HTTPS/",
        "/debian/acng-report.html/",
    ],
)
def test_outside_supported_scope_is_not_requested(db_path, path, monkeypatch):
    monkeypatch.setattr(browse, "fetch", lambda _: pytest.fail("unsupported path fetched"))
    with TestClient(create_app(Settings(db_path))) as client:
        assert client.get("/api/v1/browse", params={"path": path}).status_code == 404


def test_root_catalog_and_pagination_api(db_path, monkeypatch):
    monkeypatch.setattr(browse, "fetch", lambda _: pytest.fail("root must be local catalog"))
    with TestClient(create_app(Settings(db_path))) as client:
        result = client.get("/api/v1/browse?limit=2").json()
        assert result["kind"] == "root" and result["parent"] is None
        assert result["total"] == 5 and result["has_more"] is True
        assert [item["href"] for item in result["entries"]] == ["/debian/", "/debian-security/"]
        assert all(item["size_bytes"] is None for item in result["entries"])
        assert client.get("/api/v1/browse?limit=201").status_code == 422
        assert client.post("/api/v1/browse").status_code == 405


def test_parser_only_immediate_safe_supported_anchors_and_rounded_sizes():
    rows = [
        ("main/", "2026-10-02 08:30", "-"),
        ("InRelease", "2026-10-02 08:30", "137K"),
        ("Release.gpg", "2026-10-02 08:30", "819"),
        ("../", "", ""),
        ("https://evil.example/file", "", ""),
        ("//evil.example/", "", ""),
        ("/debian/pool/", "", ""),
        ("main/binary-amd64/", "", ""),
        ("main%2F", "", ""),
        ("main/?sort=1", "", ""),
        ("main/#x", "", ""),
        ("InRelease", "2020-01-01 00:00", "999"),
        ("Contents-arm64.gz", "", ""),
    ]
    result = parse("/debian/dists/trixie/", rows)
    assert len(result) == 3
    assert result[0]["name"] == "main" and result[0]["size_bytes"] is None
    assert result[1]["name"] == "InRelease" and result[1]["size_bytes"] is None
    assert result[1]["size_label"] == "137K"
    assert result[2]["size_bytes"] == 819
    assert all("Untrusted" not in item["name"] for item in result)


def test_preformatted_apache_and_pool_architecture_filter():
    parser = browse.DirectoryParser("/debian/pool/main/h/hello/")
    parser.feed(
        '<title>Index of /x</title><pre><a href="hello_2.10-5_amd64.deb">hello</a> 2026-10-02 08:30 52K\n<a href="hello_2.10-5_arm64.deb">arm</a> 2026-10-02 08:30 50K\n<a href="hello_2.10.orig.tar.gz">src</a> 2026-10-02 08:30 1M\n</pre>'
    )
    parser.finish()
    result = list(parser.items.values())
    assert len(result) == 1
    assert result[0]["size_label"] == "52K" and result[0]["size_bytes"] is None


def test_every_listed_fixture_file_matches_actual_nginx_allowlist():
    config = (Path(__file__).resolve().parents[2] / "deploy" / "apt-nginx-http.conf").read_text()
    expressions = []
    for line in config.split("$sudo_apt_allowed {", 1)[1].split("\n}", 1)[0].splitlines():
        match = re.fullmatch(r'\s*(".*")\s+1;', line)
        if match:
            expressions.append(re.compile(json.loads(match[1])[1:]))
    leaves = [
        ("/debian/dists/trixie/", ["InRelease", "Release", "Release.gpg"]),
        ("/ubuntu/dists/jammy/main/binary-amd64/", ["Packages.xz", "Release"]),
        ("/ubuntu-security/dists/noble-security/main/source/", ["Sources.gz"]),
        ("/debian/dists/bookworm/main/binary-amd64/Packages.diff/", ["Index"]),
        ("/debian/dists/trixie/main/binary-all/by-hash/SHA256/", ["a" * 64]),
        ("/debian-security/pool/updates/main/h/hello/", ["hello_1_all.deb"]),
        ("/ubuntu/dists/noble/main/i18n/", ["Translation-en.xz"]),
        ("/ubuntu/dists/noble/main/dep11/", ["icons-64x64@2.tar.gz"]),
    ]
    for path, names in leaves:
        items = parse(path, [(name, "", "") for name in names])
        assert len(items) == len(names)
        assert all(any(pattern.match(item["href"]) for pattern in expressions) for item in items)


@pytest.fixture
def server(monkeypatch):
    response = {
        "status": 200,
        "body": index([("main/", "", ""), ("InRelease", "", "")]),
        "headers": {"Content-Type": "text/html"},
    }
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(
                (self.path, self.headers.get("Authorization"), self.headers.get("Cookie"))
            )
            self.send_response(response["status"])
            for name, value in response["headers"].items():
                self.send_header(name, value)
            self.end_headers()
            try:
                self.wfile.write(response["body"])
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *_):
            pass

    http_server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=http_server.serve_forever, daemon=True)
    thread.start()

    def origin(host, timeout):
        assert host in {value[0] for value in browse.ORIGINS.values()}
        return http.client.HTTPConnection("127.0.0.1", http_server.server_port, timeout=timeout)

    # The transport fixture replaces only the TLS endpoint; parser, request
    # paths, limits, status and redirect handling execute unchanged.
    monkeypatch.setattr(browse, "OriginConnection", origin)
    monkeypatch.setenv("HTTPS_PROXY", "http://invalid.example:1")
    try:
        yield response, requests
    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join()


def test_fixed_origin_transport_and_no_client_credentials(server):
    _, requests = server
    assert len(browse.fetch("/debian/dists/trixie/")) == 2
    assert requests == [("/debian/dists/trixie/", None, None)]


@pytest.mark.parametrize(
    "case",
    [
        "redirect",
        "unavailable",
        "not_html",
        "not_index",
        "declared_limit",
        "stream_limit",
        "truncated",
    ],
)
def test_real_http_upstream_failures_are_errors_not_empty_success(server, case):
    response, requests = server
    if case == "redirect":
        response.update(status=302, headers={"Location": "https://evil.example/"})
    elif case == "unavailable":
        response["status"] = 503
    elif case == "not_html":
        response["headers"] = {"Content-Type": "text/plain"}
    elif case == "not_index":
        response["body"] = b"<html>Backend failure</html>"
    elif case == "declared_limit":
        response["headers"]["Content-Length"] = str(browse.READ_LIMIT + 1)
    elif case == "stream_limit":
        response["body"] = b"x" * (browse.READ_LIMIT + 1)
    elif case == "truncated":
        response["headers"]["Content-Length"] = "99999"
    with pytest.raises(browse.BrowseError) as error:
        browse.fetch("/debian/dists/trixie/")
    assert error.value.status == 502 and len(requests) == 1


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "10.1.2.3", "::1", "fe80::1"])
def test_origin_dns_cannot_target_private_services(monkeypatch, address):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443))],
    )
    connection = browse.OriginConnection("deb.debian.org", timeout=3)
    assert connection._context.verify_mode == ssl.CERT_REQUIRED
    assert connection._context.check_hostname is True
    with pytest.raises(OSError):
        connection.connect()


def test_cache_expiry_does_not_hide_upstream_failure_and_global_sort(db_path, monkeypatch):
    calls = []
    items = [
        browse.entry("z", "/debian/z/", True),
        browse.entry("a", "/debian/a", False),
        browse.entry("b", "/debian/b/", True),
    ]

    def fetch(path):
        calls.append(path)
        return items

    monkeypatch.setattr(browse, "fetch", fetch)
    browser = browse.Browser()
    try:
        result = browse.listing(browser, Settings(db_path), "/debian/", 1, 1)
        assert result["entries"][0]["name"] == "z" and result["total"] == 3
        browse.listing(browser, Settings(db_path), "/debian/", 0, 200)
        assert len(calls) == 1
        browser.cache["/debian/"].expires = 0

        def fail(_):
            raise browse.BrowseError(502, "Unavailable")

        monkeypatch.setattr(browse, "fetch", fail)
        with pytest.raises(browse.BrowseError):
            browser.upstream("/debian/")
    finally:
        browser.close()


def test_cache_has_entry_and_memory_bounds(monkeypatch):
    monkeypatch.setattr(browse, "CACHE_BYTES", 1000)
    monkeypatch.setattr(
        browse, "fetch", lambda _: [browse.entry("a" * 200, "/debian/" + "a" * 200, False)]
    )
    browser = browse.Browser()
    try:
        for number in range(20):
            browser.upstream(f"/debian/pool/main/a/a{number}/")
        assert len(browser.cache) <= 8
        assert sum(item.bytes for item in browser.cache.values()) <= 1000
    finally:
        browser.close()


def test_api_reports_upstream_failure_without_private_details(db_path, monkeypatch):
    def unavailable(_):
        raise browse.BrowseError(502, "Official upstream directory is unavailable")

    monkeypatch.setattr(browse, "fetch", unavailable)
    with TestClient(create_app(Settings(db_path))) as client:
        response = client.get("/api/v1/browse", params={"path": "/debian/"})
    assert response.status_code == 502
    assert "entries" not in response.json()
    assert "http" not in response.text and "127.0.0.1" not in response.text


def test_excessive_anchor_count_rejected_without_partial_result(monkeypatch):
    monkeypatch.setattr(browse, "ENTRY_LIMIT", 1)
    parser = browse.DirectoryParser("/debian/")
    with pytest.raises(browse.BrowseError):
        parser.feed(index([(f"a{number}/", "", "") for number in range(34)]).decode())


def test_fetch_deadline_and_concurrency_remain_bounded(monkeypatch):
    entered, release = Event(), Event()
    count = []

    def slow(_):
        count.append(1)
        if len(count) == 2:
            entered.set()
        release.wait(2)
        return []

    monkeypatch.setattr(browse, "fetch", slow)
    monkeypatch.setattr(browse, "DEADLINE", 0.05)
    browser = browse.Browser()
    try:
        with ThreadPoolExecutor(2) as executor:
            first = executor.submit(browser.upstream, "/debian/")
            second = executor.submit(browser.upstream, "/ubuntu/")
            assert entered.wait(1)
            with pytest.raises(browse.BrowseError) as busy:
                browser.upstream("/debian-security/")
            assert busy.value.status == 503
            for result in (first, second):
                with pytest.raises(browse.BrowseError) as timeout:
                    result.result()
                assert timeout.value.status == 502
    finally:
        release.set()
        browser.close()


def publication(db_path):
    now = time.time()
    release = "ubuntu-22.04-server-amd64"
    fingerprint = "a" * 64
    directory = fingerprint + "-" + "b" * 12
    job = Queue(db_path).enqueue(release, fingerprint, provenance="fixture")
    base = f"/iso/releases/{release}/versions/{directory}/"
    with transaction(db_path) as connection:
        connection.execute(
            "INSERT INTO iso_publications(release_id,fingerprint,job_id,lease_token,directory_name,state,verified_at,published_at) VALUES(?,?,?,?,?,'committed',?,?)",
            (release, fingerprint, job.job_id, "fixture", directory, now, now),
        )
        connection.execute(
            "UPDATE releases SET published_fingerprint=?,published_at=?,verified_at=?,bytes=1234,download_url=?,checksum_url=?,signature_url=?,provenance='fixture' WHERE id=?",
            (
                fingerprint,
                now,
                now,
                "https://dev.example" + base + "ubuntu.iso",
                "https://dev.example" + base + "SHA256SUMS",
                "https://dev.example" + base + "SHA256SUMS.gpg",
                release,
            ),
        )
    return base


def test_iso_tree_only_current_verified_fresh_publications_no_filesystem(db_path, monkeypatch):
    base = publication(db_path)
    settings = Settings(db_path, public_base_url="https://dev.example", iso_storage_required=True)
    browser = browse.Browser()
    try:
        assert browse.listing(browser, settings, "/iso/", 0, 200)["entries"] == []
        Monitor(db_path).storage_mount("mirror-storage", True, observed_at=time.time())
        result = browse.listing(browser, settings, base, 0, 200)
        assert len(result["entries"]) == 3
        iso = next(item for item in result["entries"] if item["name"] == "ubuntu.iso")
        assert iso["href"] == base + "ubuntu.iso" and iso["size_bytes"] == 1234
        assert (
            browse.listing(browser, settings, "/iso/", 0, 200)["entries"][0]["href"]
            == "/iso/releases/"
        )
        future = time.time() + 181
        monkeypatch.setattr(browse.time, "time", lambda: future)
        assert browse.listing(browser, settings, "/iso/", 0, 200)["entries"] == []
        with pytest.raises(browse.BrowseError):
            browse.listing(browser, settings, "/iso/staging/", 0, 200)
    finally:
        browser.close()


def test_uncommitted_iso_record_not_listed(db_path):
    publication(db_path)
    with transaction(db_path) as connection:
        connection.execute("UPDATE iso_publications SET state='prepared'")
    browser = browse.Browser()
    try:
        assert (
            browse.listing(
                browser, Settings(db_path, public_base_url="https://dev.example"), "/iso/", 0, 200
            )["entries"]
            == []
        )
    finally:
        browser.close()
