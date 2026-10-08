from contextlib import contextmanager
from copy import deepcopy
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import shutil
import ssl
import subprocess
from threading import Thread
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "development_probe", ROOT / "scripts/probe_development.py"
)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
NOW = 1790899200


def healthy_catalog():
    return {
        "environment": "development",
        "generated_at": probe.utc(NOW),
        "version": {"version": "v0.2.0-dev.1", "commit": "a" * 40},
        "summary": {"package_state": "available", "iso_state": "not_configured"},
        "stats": dict.fromkeys(
            ("download_bytes", "cache_hit_ratio", "storage_total_bytes", "storage_free_bytes")
        ),
        "alerts": [],
        "packages": [
            {
                "id": key,
                "name": values[0],
                "version": values[1],
                "architecture": "amd64",
                "health": "available",
                "last_check": probe.utc(NOW - 10),
                "description": "Sampled metadata",
                "base_url": probe.ORIGIN + "/" + values[0].lower() + "/",
                "provenance": "runtime",
            }
            for key, values in probe.PACKAGE_CATALOG.items()
        ],
        "releases": [
            {
                "id": key,
                "distribution": values[0],
                "version": values[1],
                "variant": values[2],
                "architecture": "amd64",
                "state": "not_configured",
                "last_check": probe.utc(NOW - 10),
                "last_successful_check": probe.utc(NOW - 10),
                "consecutive_check_failures": 0,
                "published_at": None,
                "verified_at": None,
                "checksum_url": None,
                "signature_url": None,
                "download_url": None,
                "queued_at": None,
                "bytes": None,
                "warning": None,
                "provenance": "upstream",
            }
            for key, values in probe.ISO_CATALOG.items()
        ],
    }


@pytest.fixture(scope="module")
def certificates(tmp_path_factory):
    directory = tmp_path_factory.mktemp("probe-tls")
    executable = shutil.which("openssl")
    fallback = Path("C:/Program Files/Git/usr/bin/openssl.exe")
    if executable is None and fallback.is_file():
        executable = str(fallback)
    if executable is None:
        pytest.skip("Network boundary tests require OpenSSL for an isolated local certificate")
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
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ],
        cwd=directory,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return directory


@contextmanager
def tls_server(certificates, responder):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            requests.append((self.path, self.headers.get("Authorization")))
            status, headers, body = responder(self.path, self.headers)
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificates / "cert.pem", certificates / "key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    trusted = ssl.create_default_context(cafile=str(certificates / "cert.pem"))

    def connection(host, *, timeout, context):
        assert host == probe.HOST
        return http.client.HTTPSConnection(
            "localhost", server.server_port, timeout=timeout, context=context
        )

    try:
        yield server, requests, probe.HTTPSReader(_context=trusted, _connection=connection)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def responder_for(catalog):
    version = {**catalog["version"], "environment": "development"}

    def respond(path, headers):
        if headers.get("Authorization") != probe.authorization("probe-reader", "fixture-password"):
            return 401, {"WWW-Authenticate": 'Basic realm="development"'}, b"not authenticated"
        if path == "/":
            return 200, {"Content-Type": "text/html"}, b"<!doctype html><title>Development</title>"
        payload = version if path == "/api/v1/version" else catalog
        return 200, {"Content-Type": "application/json"}, json.dumps(payload).encode()

    return respond


def test_real_tls_authenticated_probe_validates_catalog_and_emits_only_safe_fields(
    certificates, tmp_path
):
    catalog = healthy_catalog()
    catalog["packages"][0]["description"] = (
        "discarded: fixture-password 192.0.2.12 /private/internal"
    )
    with tls_server(certificates, responder_for(catalog)) as (_, requests, reader):
        report = probe.probe("probe-reader", "fixture-password", reader=reader, now=NOW)
    assert report["state"] == "ok"
    assert (
        report["origin_availability"] == "reachable" and report["api_availability"] == "available"
    )
    assert len(requests) == 5
    assert requests[0][1] is None and requests[1][1] is None
    assert all(
        value == probe.authorization("probe-reader", "fixture-password")
        for _, value in requests[2:]
    )
    assert len(report["checks"]) == 21
    probe.write_report(report, tmp_path, secrets=("probe-reader", "fixture-password"))
    for name in ("status.json", "status.html"):
        output = (tmp_path / name).read_text()
        assert (
            "192.0.2.12" not in output
            and "/private/internal" not in output
            and "fixture-password" not in output
        )
    assert json.loads((tmp_path / "status.json").read_text())["version"]["commit"] == "a" * 40


def test_tls_rejection_occurs_before_credentials_are_sent(certificates):
    with tls_server(certificates, lambda *_: (200, {}, b"")) as (server, requests, _):
        reader = probe.HTTPSReader(
            _connection=lambda host, **kwargs: http.client.HTTPSConnection(
                "localhost", server.server_port, **kwargs
            )
        )
        result, _ = reader.get("/", authorization=probe.authorization("reader", "private-secret"))
    assert result["reason"] == "tls_verification_failed"
    assert result["tls_verified"] is False and result["http_status"] is None
    assert requests == []


def test_hostname_validation_cannot_be_disabled_or_bypassed(certificates):
    with pytest.raises(ValueError):
        probe.HTTPSReader(_context=ssl._create_unverified_context())
    with tls_server(certificates, lambda *_: (200, {}, b"")) as (server, requests, _):
        context = ssl.create_default_context(cafile=str(certificates / "cert.pem"))
        reader = probe.HTTPSReader(
            _context=context,
            _connection=lambda host, **kwargs: http.client.HTTPSConnection(
                "127.0.0.1", server.server_port, **kwargs
            ),
        )
        result, _ = reader.get("/", authorization="Basic private-token")
    assert result["reason"] == "tls_verification_failed" and requests == []


def test_redirect_is_recorded_and_never_followed_with_credentials(certificates):
    with tls_server(
        certificates,
        lambda *_: (302, {"Location": "http://127.0.0.1/private?credential=secret"}, b""),
    ) as (_, requests, reader):
        result, body = reader.get("/api/v1/status", authorization="Basic private-token")
    assert result["http_status"] == 302 and result["reason"] == "redirect_rejected"
    assert body == b"" and len(requests) == 1
    assert "127.0.0.1" not in json.dumps(result)


@pytest.mark.parametrize(
    "path",
    [
        "https://evil.invalid/",
        "//evil.invalid/",
        "/api/v1/status?token=secret",
        "/../private",
        "/api/v1/alerts/1/acknowledge",
    ],
)
def test_reader_accepts_only_fixed_read_only_paths(path):
    with pytest.raises(ValueError):
        probe.HTTPSReader().get(path, authorization="Basic private-token")


def test_oversized_response_is_bounded_and_raw_body_is_discarded(certificates):
    with tls_server(
        certificates,
        lambda *_: (200, {"Content-Type": "application/json"}, b"x" * (probe.BODY_LIMIT + 1)),
    ) as (_, _, reader):
        result, body = reader.get("/api/v1/status")
    assert result["reason"] == "body_limit_exceeded" and body == b""


def test_actual_http_failure_is_preserved_without_logging_response_body(certificates):
    with tls_server(
        certificates, lambda *_: (503, {}, b"secret=fixture-password host=192.0.2.1 /internal/path")
    ) as (_, _, reader):
        report = probe.probe("probe-reader", "fixture-password", reader=reader, now=NOW)
    assert report["state"] == "failed"
    assert all(row["http_status"] == 503 for row in report["checks"] if "http_status" in row)
    serialized = json.dumps(report)
    assert (
        "fixture-password" not in serialized
        and "192.0.2.1" not in serialized
        and "/internal/path" not in serialized
    )


def test_request_deadline_handles_a_server_that_does_not_send_headers(certificates):
    def delayed(*_):
        time.sleep(2)
        return 200, {}, b"late"

    with tls_server(certificates, delayed) as (_, _, reader):
        reader.timeout = 1
        started = time.monotonic()
        result, _ = reader.get("/")
        assert time.monotonic() - started < 1.8
    assert result["reason"] == "request_timeout"


@pytest.mark.parametrize(
    "change",
    [
        lambda data: data["packages"].pop(),
        lambda data: data["releases"].append(deepcopy(data["releases"][0])),
        lambda data: data["packages"][0].update(architecture="arm64"),
        lambda data: data["releases"][0].update(download_url="https://other.invalid/image.iso"),
        lambda data: data["releases"][0].update(state="UP_TO_DATE"),
        lambda data: data.update(generated_at=probe.utc(NOW - 121)),
    ],
)
def test_catalog_is_complete_and_cannot_report_unverified_publication(change):
    data = healthy_catalog()
    change(data)
    with pytest.raises(ValueError):
        probe.catalog_status(data, now=NOW)


def test_stale_unknown_and_fixture_metadata_are_not_healthy():
    data = healthy_catalog()
    data["packages"][0]["last_check"] = probe.utc(NOW - probe.PACKAGE_MAX_AGE)
    data["releases"][0]["provenance"] = "fixture"
    data["releases"][1]["last_successful_check"] = None
    _, checks = probe.catalog_status(data, now=NOW)
    assert [row["state"] for row in checks].count("degraded") == 3


@pytest.mark.parametrize("health,age", [("available", 10), ("degraded", 10), ("available", 901)])
def test_retained_archive_support_is_reported_without_weakening_health(health, age, tmp_path):
    data = healthy_catalog()
    entry = next(row for row in data["packages"] if row["id"] == "debian-11-amd64")
    entry.update(
        health=health,
        last_check=probe.utc(NOW - age),
        metadata_policy="retained_archive",
        security_support_ended_on="2026-08-31",
        support_notice="Official security updates ended on 2026-08-31; retained downloads remain available.",
    )
    version, checks = probe.catalog_status(data, now=NOW)
    row = next(item for item in checks if item["name"] == entry["id"])
    assert row["state"] == ("ok" if health == "available" and age < 900 else "degraded")
    assert row["security_support_ended_on"] == "2026-08-31"
    report = probe.probe("", "", now=NOW)
    report.update(version=version, checks=checks, state=row["state"])
    summary = tmp_path / "summary.md"
    probe.write_report(report, tmp_path, summary_path=summary)
    for path in (tmp_path / "status.html", summary):
        text = path.read_text(encoding="utf-8")
        assert "Retained archive" in text
        assert entry["support_notice"] in text
    stored = json.loads((tmp_path / "status.json").read_text())
    assert (
        next(item for item in stored["checks"] if item["name"] == entry["id"])["metadata_policy"]
        == "retained_archive"
    )


@pytest.mark.parametrize(
    "values",
    [
        {"metadata_policy": "retained_archive"},
        {
            "metadata_policy": "ignore_expiry",
            "security_support_ended_on": None,
            "support_notice": None,
        },
        {
            "metadata_policy": "standard",
            "security_support_ended_on": "2026-08-31",
            "support_notice": "ended",
        },
        {
            "metadata_policy": "retained_archive",
            "security_support_ended_on": "2026-08-31",
            "support_notice": 123,
        },
    ],
)
def test_invalid_lifecycle_fields_cannot_change_probe_contract(values):
    data = healthy_catalog()
    next(row for row in data["packages"] if row["id"] == "debian-11-amd64").update(values)
    with pytest.raises(ValueError, match="catalog_shape"):
        probe.catalog_status(data, now=NOW)


def test_duplicate_json_fields_are_rejected():
    with pytest.raises(ValueError):
        json.loads(
            '{"environment":"development","environment":"production"}',
            object_pairs_hook=probe.unique_object,
        )


def test_failed_publication_is_reported_even_when_metadata_is_fresh():
    data = healthy_catalog()
    data["releases"][0]["state"] = "FAILED"
    _, checks = probe.catalog_status(data, now=NOW)
    row = next(value for value in checks if value["name"] == data["releases"][0]["id"])
    assert row["state"] == "degraded" and row["reason"] == "publication_requires_attention"


def test_storage_hidden_publication_is_degraded_despite_fresh_upstream_metadata():
    data = healthy_catalog()
    published = data["releases"][0]
    published.update(
        state="unknown",
        published_at=probe.utc(NOW - 60),
        verified_at=probe.utc(NOW - 61),
        bytes=1024,
        warning="Storage availability is unconfirmed; downloads are hidden.",
    )
    _, checks = probe.catalog_status(data, now=NOW)
    row = next(value for value in checks if value["name"] == published["id"])
    assert row["state"] == "degraded" and row["reason"] == "publication_requires_attention"
    assert all(value["state"] == "ok" for value in checks if value["name"] != published["id"])


def test_version_disagreement_and_unprotected_api_fail_the_probe(certificates):
    data = healthy_catalog()
    base = responder_for(data)

    def response(path, headers):
        if path == "/api/v1/status" and headers.get("Authorization") is None:
            return 200, {"Content-Type": "application/json"}, json.dumps(data).encode()
        if path == "/api/v1/version" and headers.get("Authorization") is not None:
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {"version": "v0.1.0-dev.1", "commit": "b" * 40, "environment": "development"}
                ).encode(),
            )
        return base(path, headers)

    with tls_server(certificates, response) as (_, _, reader):
        report = probe.probe("probe-reader", "fixture-password", reader=reader, now=NOW)
    assert report["state"] == "failed"
    values = {row["name"]: row for row in report["checks"]}
    assert values["api_authentication_boundary"]["reason"] == "unexpected_http_status"
    assert values["catalog_contract"]["reason"] == "version_mismatch"


def test_absent_secrets_still_write_failed_reports_without_network(monkeypatch, tmp_path):
    monkeypatch.delenv("SUDO_PROBE_USERNAME", raising=False)
    monkeypatch.delenv("SUDO_PROBE_PASSWORD", raising=False)
    summary = tmp_path / "job-summary.md"
    assert probe.main(["--output", str(tmp_path), "--summary", str(summary)]) == 1
    assert (
        json.loads((tmp_path / "status.json").read_text())["checks"][0]["reason"]
        == "credentials_unavailable"
    )
    assert (tmp_path / "status.html").exists()
    assert "credentials_unavailable" in summary.read_text()


def test_workflow_reuses_pinned_actions_and_preserves_private_failure_artifacts():
    workflow = (ROOT / ".github/workflows/probe-development.yml").read_text()
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    actions = [
        line.strip().removeprefix("- uses: ").split(" #")[0]
        for line in workflow.splitlines()
        if "- uses: actions/" in line
    ]
    actions += [
        line.strip().removeprefix("uses: ").split(" #")[0]
        for line in workflow.splitlines()
        if line.strip().startswith("uses: actions/")
    ]
    assert actions and all(action in ci for action in actions)
    assert "if: always()" in workflow and "github.event.repository.private == true" in workflow
    assert "cron: '7 * * * *'" in workflow and "workflow_dispatch:" in workflow
    assert "DEV_PROBE_BASIC_USERNAME" in workflow and "DEV_PROBE_BASIC_PASSWORD" in workflow
    assert "deploy-pages" not in workflow and "contents: write" not in workflow


def test_metadata_degradation_does_not_claim_that_origin_is_offline(certificates):
    data = healthy_catalog()
    row = next(row for row in data["packages"] if row["id"] == "debian-11-amd64")
    row["health"] = "degraded"
    with tls_server(certificates, responder_for(data)) as (_, _, reader):
        report = probe.probe("probe-reader", "fixture-password", reader=reader, now=NOW)
    assert report["state"] == "degraded" and report["metadata_state"] == "degraded"
    assert (
        report["origin_availability"] == "reachable" and report["api_availability"] == "available"
    )
    assert report["schedule"] == {
        "requested_interval_seconds": 3600,
        "actual_cadence_guaranteed": False,
        "continuous_monitoring": False,
    }


def test_job_summary_preserves_degraded_state_and_redacts_credentials(tmp_path):
    report = probe.probe("", "", now=NOW)
    report.update(
        state="degraded",
        origin_availability="reachable",
        api_availability="available",
        metadata_state="degraded",
    )
    report["checks"] = [
        probe.check("api_status", "ok", "expected_http_status"),
        probe.check("debian-11-amd64", "degraded", "metadata_unhealthy_or_stale"),
        probe.check("<script>|fixture-password\n", "failed", "fixture-password"),
    ]
    summary = tmp_path / "job-summary.md"
    summary.write_text("Existing job summary\n", encoding="utf-8")
    probe.write_report(report, tmp_path, secrets=("fixture-password",), summary_path=summary)
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("Existing job summary\n")
    assert "**degraded**" in text and "**reachable**" in text and "**available**" in text
    assert "debian-11-amd64" in text and "metadata_unhealthy_or_stale" in text
    assert "api_status" not in text
    assert "fixture-password" not in text and "<script>" not in text
    assert "&lt;script&gt;&#124;[redacted] " in text
