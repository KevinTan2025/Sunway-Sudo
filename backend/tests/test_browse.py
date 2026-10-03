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
from types import SimpleNamespace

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


@pytest.fixture
def chunks_origin(monkeypatch):
    state = {"chunks": [], "headers": {"Content-Type": "text/html"}, "reads": 0, "closed": False}

    class Response:
        status = 200

        def getheader(self, name, default=None):
            return state["headers"].get(name, default)

        def read1(self, maximum):
            state["reads"] += 1
            if not state["chunks"]:
                return b""
            block = state["chunks"].pop(0)
            if len(block) > maximum:
                state["chunks"].insert(0, block[maximum:])
                block = block[:maximum]
            return block

    class Connection:
        sock = None

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return Response()

        def close(self):
            state["closed"] = True

    # Deterministic transport chunk boundaries exercise the real fetch decoder,
    # parser, limits and finalization; real HTTP behavior is tested separately.
    monkeypatch.setattr(browse, "OriginConnection", lambda *args, **kwargs: Connection())
    return state


@pytest.mark.parametrize("preformatted", [False, True])
def test_streaming_matches_whole_listing_at_every_byte_boundary(chunks_origin, preformatted):
    path = "/debian/pool/main/l/linux/"
    link = '<a href="linux_1_amd64.deb">édition &amp; 安全</a>'
    body = (
        "<title>  Index of /debian/</title><h1>Index of /debian/</h1>"
        + (
            "<pre>" + link + " 2026-10-03 00:48 819\n</pre>"
            if preformatted
            else "<table><tr><td>"
            + link
            + "</td><td>2026-10-03 00:48</td><td>819</td></tr></table>"
        )
    ).encode()
    chunks_origin["chunks"] = [body]
    whole = browse.fetch(path)
    assert len(whole) == 1
    assert whole[0]["modified_label"] == "2026-10-03 00:48"
    assert whole[0]["size_label"] == "819" and whole[0]["size_bytes"] == 819
    for boundary in range(1, len(body)):
        chunks_origin["chunks"] = [body[:boundary], body[boundary:]]
        assert browse.fetch(path) == whole
    chunks_origin["chunks"] = [body[pos : pos + 1] for pos in range(len(body))]
    assert browse.fetch(path) == whole


@pytest.mark.parametrize("suffix", [b"\xff", b"\xe5\xae"])
def test_streaming_rejects_invalid_or_incomplete_utf8(chunks_origin, suffix):
    chunks_origin["chunks"] = [index([]), suffix]
    with pytest.raises(browse.BrowseError) as failure:
        browse.fetch("/debian/pool/main/l/linux/")
    assert failure.value.status == 502 and chunks_origin["closed"]


@pytest.mark.parametrize("declared", [False, True])
def test_large_pool_filters_architectures_without_exceeding_retained_limit(server, declared):
    response, requests = server
    response["body"] = index(
        [(f"linux_{number}_arm64.deb", "2026-10-03 00:48", "1M") for number in range(22000)]
        + [("linux_1_amd64.deb", "2026-10-03 00:48", "819")]
    )
    assert browse.READ_LIMIT < len(response["body"]) < browse.POOL_READ_LIMIT
    if declared:
        response["headers"]["Content-Length"] = str(len(response["body"]))
    result = browse.fetch("/debian/pool/main/l/linux/")
    assert len(result) == 1 and result[0]["size_bytes"] == 819
    assert requests == [("/debian/pool/main/l/linux/", None, None)]


@pytest.mark.parametrize("path", ["/debian/", "/debian/dists/trixie/main/source/"])
def test_nonpool_keeps_original_budget(path):
    assert browse.upstream_limits(path) == (2 * 1024 * 1024, 10032)
    assert browse.upstream_limits("/debian/pool/main/l/linux/") == (16 * 1024 * 1024, 65536)


@pytest.mark.parametrize("declared", [False, True])
def test_pool_oversize_rejected_with_and_without_content_length(server, monkeypatch, declared):
    response, requests = server
    monkeypatch.setattr(browse, "POOL_READ_LIMIT", 1024)
    response["body"] = index([]) + b" " * 1024
    if declared:
        response["headers"]["Content-Length"] = str(len(response["body"]))
    with pytest.raises(browse.BrowseError) as failure:
        browse.fetch("/ubuntu/pool/main/l/linux/")
    assert failure.value.status == 502 and len(requests) == 1


@pytest.mark.parametrize("header", ["-1", "not-a-size", "9" * 5000])
def test_invalid_content_length_is_safe_upstream_error(chunks_origin, header):
    chunks_origin["headers"]["Content-Length"] = header
    with pytest.raises(browse.BrowseError) as failure:
        browse.fetch("/debian/pool/main/l/linux/")
    assert failure.value.status == 502 and chunks_origin["reads"] == 0


def test_raw_anchor_work_limit_counts_filtered_and_duplicate_entries(monkeypatch):
    monkeypatch.setattr(browse, "POOL_ANCHOR_LIMIT", 3)
    parser = browse.DirectoryParser("/debian/pool/main/l/linux/")
    parser.feed(index([("linux_1_arm64.deb", "", "")] * 3).decode())
    assert parser.anchors == 3 and not parser.items
    with pytest.raises(browse.BrowseError):
        parser.feed('<a href="linux_1_arm64.deb">ignored</a>')


def test_retained_limit_is_independent_and_duplicates_do_not_consume_it(monkeypatch):
    monkeypatch.setattr(browse, "ENTRY_LIMIT", 2)
    parser = browse.DirectoryParser("/debian/pool/main/l/linux/")
    parser.feed(
        index(
            [("linux_1_arm64.deb", "", "")] * 40
            + [("linux_1_amd64.deb", "", "")] * 3
            + [("linux_1_all.deb", "", "")]
        ).decode()
    )
    assert len(parser.items) == 2 and parser.anchors == 44
    with pytest.raises(browse.BrowseError):
        parser.feed('<a href="linux_2_amd64.deb">third</a>')
    assert len(parser.items) == 2


def test_listing_limit_failure_never_returns_partial_api_success(server, db_path, monkeypatch):
    response, _ = server
    monkeypatch.setattr(browse, "ENTRY_LIMIT", 2)
    response["body"] = index([(f"linux_{number}_amd64.deb", "", "") for number in range(3)])
    with TestClient(create_app(Settings(db_path))) as client:
        result = client.get("/api/v1/browse", params={"path": "/debian/pool/main/l/linux/"})
    assert result.status_code == 502
    assert "entries" not in result.json() and "total" not in result.json()


@pytest.mark.parametrize("start", ['<a href="', "<!--", "<script>"])
def test_unfinished_markup_is_bounded_across_small_feeds(start):
    parser = browse.DirectoryParser("/debian/pool/main/l/linux/")
    parser.feed(start)
    with pytest.raises(browse.BrowseError) as failure:
        for _ in range(80):
            parser.feed("x" * 1024)
            # Count actual fragments independently of HTMLParser's counter.
            buffered = len(parser.rawdata) + sum(map(len, getattr(parser, "_pending", ())))
            assert buffered <= browse.PENDING_HTML_LIMIT
    assert failure.value.status == 502
    buffered = len(parser.rawdata) + sum(map(len, getattr(parser, "_pending", ())))
    assert browse.PENDING_HTML_LIMIT < buffered <= browse.PENDING_HTML_LIMIT + 1024
    assert len(parser.heading) <= 256 and len(parser.metadata) <= 256


@pytest.mark.parametrize("start", [b'<a href="', b"<!--", b"<script>"])
def test_excessive_unfinished_markup_never_returns_partial_listing(server, db_path, start):
    response, _ = server
    response["body"] = (
        index([("linux_1_amd64.deb", "2026-10-03 00:48", "819")])
        + start
        + b"x" * (browse.PENDING_HTML_LIMIT + 2 * browse.PARSE_CHUNK_SIZE)
    )
    with TestClient(create_app(Settings(db_path))) as client:
        result = client.get("/api/v1/browse", params={"path": "/debian/pool/main/l/linux/"})
    assert result.status_code == 502
    assert "entries" not in result.json() and "total" not in result.json()


def test_large_valid_text_does_not_fill_pending_or_heading_metadata_buffers():
    parser = browse.DirectoryParser("/debian/pool/main/l/linux/")
    parser.feed("<h1>Index of /debian/" + "x" * 100000 + "</h1>")
    parser.feed('<pre><a href="linux_1_amd64.deb">one</a> 2026-10-03 00:48 137K ')
    for _ in range(100):
        parser.feed("extra " * 1000)
    parser.feed("</pre>")
    parser.close()
    assert parser.is_index and len(parser.heading) == 256 and not parser.rawdata
    item = next(iter(parser.items.values()))
    assert item["size_label"] == "137K" and item["size_bytes"] is None
    assert item["modified_label"] == "2026-10-03 00:48"


def test_incomplete_entity_cannot_grow_parser_memory_without_a_bound():
    parser = browse.DirectoryParser("/debian/pool/main/l/linux/")
    parser.feed("&unfinished")
    try:
        for _ in range(80):
            parser.feed("x" * 1024)
            buffered = len(parser.rawdata) + sum(map(len, getattr(parser, "_pending", ())))
            assert buffered <= browse.PENDING_HTML_LIMIT
    except browse.BrowseError as failure:
        # Python HTMLParser versions differ in when invalid entities become
        # text; either bounded consumption or explicit rejection is safe.
        assert failure.status == 502
        buffered = len(parser.rawdata) + sum(map(len, getattr(parser, "_pending", ())))
        assert buffered <= browse.PENDING_HTML_LIMIT + 1024


def test_parse_time_counts_against_fetch_deadline(chunks_origin, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(browse, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    original = browse.DirectoryParser.handle_data

    def slow_parse(self, data):
        original(self, data)
        clock[0] += browse.DEADLINE

    monkeypatch.setattr(browse.DirectoryParser, "handle_data", slow_parse)
    chunks_origin["chunks"] = [index([]), b"more"]
    with pytest.raises(browse.BrowseError) as failure:
        browse.fetch("/debian/pool/main/l/linux/")
    assert failure.value.status == 502 and chunks_origin["reads"] == 1
    assert chunks_origin["closed"]


def test_large_filtered_listing_paginates_from_one_bounded_cache(server, db_path):
    response, requests = server
    response["body"] = index(
        [(f"linux_{number:05d}_amd64.deb", "2026-10-03 00:48", "137K") for number in range(8012)]
    )
    browser = browse.Browser()
    path = "/ubuntu/pool/main/l/linux/"
    try:
        first = browse.listing(browser, Settings(db_path), path, 0, 200)
        second = browse.listing(browser, Settings(db_path), path, 200, 200)
        last = browse.listing(browser, Settings(db_path), path, 8000, 200)
        assert first["total"] == second["total"] == last["total"] == 8012
        assert first["has_more"] and second["has_more"] and not last["has_more"]
        assert len(first["entries"]) == len(second["entries"]) == 200
        assert len(last["entries"]) == 12
        assert not {x["href"] for x in first["entries"]} & {x["href"] for x in second["entries"]}
        assert first["observed_at"] == last["observed_at"] and len(requests) == 1
        assert sum(item.bytes for item in browser.cache.values()) <= browse.CACHE_BYTES
    finally:
        browser.close()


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
            second = executor.submit(browser.upstream, "/ubuntu/pool/main/l/linux/")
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
