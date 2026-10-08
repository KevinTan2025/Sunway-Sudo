"""Read-only external HTTPS observations for the fixed development origin."""

import argparse
import base64
from datetime import datetime, timezone
from html import escape
import http.client
import json
import math
import os
from pathlib import Path
import re
import socket
import ssl
from threading import Event, Timer
import time
from urllib.parse import urlsplit

HOST = "dev.sudo.kevin.moe"
ORIGIN = "https://" + HOST
PATHS = {"/", "/api/v1/version", "/api/v1/status"}
BODY_LIMIT = 256 * 1024
PACKAGE_MAX_AGE = 900
ISO_MAX_AGE = 7200
PACKAGE_CATALOG = {
    f"{family}-{version}-amd64": (family.title(), version)
    for family, versions in (
        ("ubuntu", ("22.04", "24.04", "26.04")),
        ("debian", ("11", "12", "13")),
    )
    for version in versions
}
ISO_CATALOG = {
    f"{family}-{version}-{variant}-amd64": (family.title(), version, variant)
    for family, versions, variants in (
        ("ubuntu", ("22.04", "24.04", "26.04"), ("desktop", "server")),
        ("debian", ("11", "12", "13"), ("dvd-1",)),
    )
    for version in versions
    for variant in variants
}
PACKAGE_STATES = {"available", "degraded", "unavailable", "unknown", "not_configured"}
ISO_STATES = {
    "UP_TO_DATE",
    "CHECKING",
    "UPDATE_PENDING",
    "SYNCING",
    "VERIFYING",
    "PUBLISHING",
    "FAILED",
    "RETRY_SCHEDULED",
    "DELAYED",
    "unknown",
    "not_configured",
}


def utc(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat().replace("+00:00", "Z")


def parsed_time(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", value
    ):
        raise ValueError("timestamp_shape")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def identity(value):
    if (
        not isinstance(value, dict)
        or not isinstance(value.get("version"), str)
        or not isinstance(value.get("commit"), str)
    ):
        raise ValueError("version_shape")
    if not re.fullmatch(
        r"(?:v?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-(?:dev|alpha|beta|rc)\.\d{1,6})?|dev-[0-9a-f]{12})",
        value["version"],
    ) or not re.fullmatch(r"[0-9a-f]{40}", value["commit"]):
        raise ValueError("version_shape")
    return {"version": value["version"], "commit": value["commit"]}


class HTTPSReader:
    def __init__(self, *, timeout=12, _context=None, _connection=None):
        if not 1 <= timeout <= 20:
            raise ValueError("Invalid request timeout")
        self.timeout = timeout
        self.context = _context or ssl.create_default_context()
        if not self.context.check_hostname or self.context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("Verified TLS and hostname validation are required")
        self.connection = _connection or http.client.HTTPSConnection

    def get(self, path, *, authorization=None):
        if path not in PATHS:
            raise ValueError("Only fixed probe paths are permitted")
        started = time.monotonic()
        connection = self.connection(HOST, timeout=self.timeout, context=self.context)
        expired = Event()

        def abort():
            expired.set()
            try:
                active_socket = connection.sock
                if active_socket is not None:
                    active_socket.shutdown(socket.SHUT_RDWR)
                connection.close()
            except Exception:
                # Never print a timer-thread traceback containing runtime paths.
                pass

        timer = Timer(self.timeout, abort)
        timer.daemon = True
        timer.start()
        result = {"http_status": None, "tls_verified": False, "reason": None, "elapsed_ms": None}
        body = b""
        try:
            connection.connect()
            if expired.is_set():
                raise TimeoutError()
            result["tls_verified"] = True
            headers = {
                "Accept": "application/json" if path != "/" else "text/html",
                "Accept-Encoding": "identity",
                "User-Agent": "SUDO-development-probe/1",
                "Connection": "close",
            }
            if authorization is not None:
                headers["Authorization"] = authorization
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            result["http_status"] = response.status
            result["basic_challenge"] = (
                response.getheader("WWW-Authenticate", "").lower().startswith("basic ")
            )
            result["json_type"] = (
                response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
                == "application/json"
            )
            if 300 <= response.status < 400:
                result["reason"] = "redirect_rejected"
            elif response.getheader("Content-Encoding", "identity").lower() != "identity":
                result["reason"] = "encoding_rejected"
            else:
                while True:
                    if expired.is_set() or time.monotonic() - started >= self.timeout:
                        raise TimeoutError()
                    chunk = response.read1(min(8192, BODY_LIMIT + 1 - len(body)))
                    if not chunk:
                        break
                    body += chunk
                    if len(body) > BODY_LIMIT:
                        result["reason"] = "body_limit_exceeded"
                        body = b""
                        break
        except ssl.SSLCertVerificationError:
            result["reason"] = "tls_verification_failed"
        except ssl.SSLError:
            result["reason"] = "tls_failed"
        except socket.gaierror:
            result["reason"] = "dns_failed"
        except (TimeoutError, socket.timeout):
            result["reason"] = "request_timeout"
        except (OSError, http.client.HTTPException):
            result["reason"] = (
                "request_timeout" if expired.is_set() else "connection_or_protocol_failed"
            )
        finally:
            timer.cancel()
            connection.close()
            result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
        if expired.is_set():
            result["reason"] = "request_timeout"
        return result, body


def authorization(username, password):
    if (
        not isinstance(username, str)
        or not isinstance(password, str)
        or not username
        or not password
        or len(username) > 128
        or len(password) > 512
        or ":" in username
        or any(character in username + password for character in "\r\n\x00")
    ):
        raise ValueError("credentials_unavailable")
    return "Basic " + base64.b64encode((username + ":" + password).encode()).decode("ascii")


def check(name, state, reason, **values):
    return {"name": name, "state": state, "reason": reason, **values}


def public_url(value):
    if value is None:
        return
    if not isinstance(value, str):
        raise ValueError("catalog_shape")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or parsed.netloc != HOST
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or "\\" in value
        or "%" in parsed.path
        or any(piece in (".", "..") for piece in parsed.path.split("/"))
    ):
        raise ValueError("catalog_shape")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_field")
        result[key] = value
    return result


def catalog_status(payload, *, now):
    if not isinstance(payload, dict) or payload.get("environment") != "development":
        raise ValueError("catalog_shape")
    generated_age = now - parsed_time(payload.get("generated_at"))
    if not -30 <= generated_age <= 120:
        raise ValueError("status_timestamp_stale")
    version = identity(payload.get("version"))
    if (
        not isinstance(payload.get("summary"), dict)
        or not isinstance(payload.get("stats"), dict)
        or not isinstance(payload.get("alerts"), list)
    ):
        raise ValueError("catalog_shape")
    if (
        payload["summary"].get("package_state") not in PACKAGE_STATES
        or payload["summary"].get("iso_state") not in ISO_STATES
    ):
        raise ValueError("catalog_shape")
    for field in ("download_bytes", "cache_hit_ratio", "storage_total_bytes", "storage_free_bytes"):
        if field not in payload["stats"]:
            raise ValueError("catalog_shape")
        value = payload["stats"][field]
        if value is not None and (
            type(value) not in (float, int)
            or not math.isfinite(value)
            or value < 0
            or (field == "cache_hit_ratio" and value > 1)
        ):
            raise ValueError("catalog_shape")
    checks = []
    for key, catalog in (("packages", PACKAGE_CATALOG), ("releases", ISO_CATALOG)):
        rows = payload.get(key)
        if (
            not isinstance(rows, list)
            or len(rows) != len(catalog)
            or any(not isinstance(row, dict) for row in rows)
        ):
            raise ValueError("catalog_shape")
        if {row.get("id") for row in rows} != set(catalog):
            raise ValueError("catalog_shape")
        for row in rows:
            lifecycle = {}
            expected = catalog[row["id"]]
            fields = (
                ("name", "version") if key == "packages" else ("distribution", "version", "variant")
            )
            if (
                tuple(row.get(field) for field in fields) != expected
                or row.get("architecture") != "amd64"
            ):
                raise ValueError("catalog_shape")
            if key == "packages":
                if row.get("health") not in PACKAGE_STATES or not {
                    "last_check",
                    "description",
                    "base_url",
                }.issubset(row):
                    raise ValueError("catalog_shape")
                if not isinstance(row["description"], str):
                    raise ValueError("catalog_shape")
                public_url(row["base_url"])
                stamp, max_age = row["last_check"], PACKAGE_MAX_AGE
                healthy = row["health"] == "available" and row.get("provenance") == "runtime"
                policy_fields = {"metadata_policy", "security_support_ended_on", "support_notice"}
                if policy_fields.intersection(row):
                    if not policy_fields.issubset(row):
                        raise ValueError("catalog_shape")
                    policy, ended, notice = (
                        row["metadata_policy"],
                        row["security_support_ended_on"],
                        row["support_notice"],
                    )
                    if policy == "retained_archive":
                        if (
                            row["id"] != "debian-11-amd64"
                            or ended != "2026-08-31"
                            or not isinstance(notice, str)
                            or not 1 <= len(notice) <= 400
                        ):
                            raise ValueError("catalog_shape")
                    elif policy != "standard" or ended is not None or notice is not None:
                        raise ValueError("catalog_shape")
                    lifecycle = {field: row[field] for field in sorted(policy_fields)}
            else:
                required = {
                    "last_check",
                    "last_successful_check",
                    "consecutive_check_failures",
                    "published_at",
                    "checksum_url",
                    "signature_url",
                    "download_url",
                    "queued_at",
                    "verified_at",
                    "bytes",
                    "warning",
                    "provenance",
                }
                if (
                    row.get("state") not in ISO_STATES
                    or not required.issubset(row)
                    or type(row["consecutive_check_failures"]) is not int
                    or row["consecutive_check_failures"] < 0
                    or row["provenance"] not in {"upstream", "fixture", "unobserved"}
                    or (
                        row["bytes"] is not None
                        and (type(row["bytes"]) is not int or row["bytes"] <= 0)
                    )
                    or (row["warning"] is not None and not isinstance(row["warning"], str))
                ):
                    raise ValueError("catalog_shape")
                for field in ("checksum_url", "signature_url", "download_url"):
                    public_url(row[field])
                for field in ("last_check", "published_at", "queued_at", "verified_at"):
                    if row[field] is not None:
                        parsed_time(row[field])
                if row["state"] == "UP_TO_DATE" and any(
                    row[field] is None
                    for field in (
                        "download_url",
                        "checksum_url",
                        "signature_url",
                        "bytes",
                        "published_at",
                        "verified_at",
                    )
                ):
                    raise ValueError("catalog_shape")
                stamp, max_age = row["last_successful_check"], ISO_MAX_AGE
                healthy = row["consecutive_check_failures"] == 0 and row["provenance"] == "upstream"
            age = None if stamp is None else now - parsed_time(stamp)
            fresh = age is not None and -30 <= age < max_age
            publication_fault = key == "releases" and (
                row["state"] in {"FAILED", "RETRY_SCHEDULED", "DELAYED"}
                or (row["published_at"] is not None and row["download_url"] is None)
            )
            checks.append(
                check(
                    row["id"],
                    "ok" if healthy and fresh and not publication_fault else "degraded",
                    "publication_requires_attention"
                    if publication_fault
                    else "metadata_healthy_and_fresh"
                    if healthy and fresh
                    else "metadata_unhealthy_or_stale",
                    age_seconds=round(age) if age is not None else None,
                    **lifecycle,
                )
            )
    return version, checks


def probe(username, password, *, reader=None, now=None):
    stamp = time.time() if now is None else now
    report = {
        "format": 1,
        "origin": ORIGIN,
        "observed_at": utc(stamp),
        "state": "failed",
        "version": None,
        "origin_availability": "unknown",
        "api_availability": "unknown",
        "metadata_state": "unknown",
        "checks": [],
        "scope": "External HTTPS and reported metadata; no ISO transfer or independent signature revalidation.",
        "schedule": {
            "requested_interval_seconds": 3600,
            "actual_cadence_guaranteed": False,
            "continuous_monitoring": False,
        },
        "publication": "Private workflow artifact; no public independent status page is configured.",
    }
    try:
        auth = authorization(username, password)
    except ValueError:
        report["checks"].append(check("probe_configuration", "failed", "credentials_unavailable"))
        return report
    reader = reader or HTTPSReader()
    documents = {}
    requests = (
        ("authentication_boundary", "/", None, 401),
        ("api_authentication_boundary", "/api/v1/status", None, 401),
        ("authenticated_origin", "/", auth, 200),
        ("api_version", "/api/v1/version", auth, 200),
        ("api_status", "/api/v1/status", auth, 200),
    )
    for name, path, credential, expected_status in requests:
        try:
            response, body = reader.get(path, authorization=credential)
            reason = response["reason"]
            if reason is None and response["http_status"] != expected_status:
                reason = "unexpected_http_status"
            if (
                name.endswith("authentication_boundary")
                and reason is None
                and not response.get("basic_challenge")
            ):
                reason = "basic_challenge_missing"
            if path != "/" and expected_status == 200 and reason is None:
                try:
                    if not response.get("json_type"):
                        raise ValueError()
                    documents[name] = json.loads(
                        body,
                        object_pairs_hook=unique_object,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
                    )
                except (ValueError, UnicodeError):
                    reason = "invalid_json_response"
            report["checks"].append(
                check(
                    name,
                    "failed" if reason else "ok",
                    reason or "expected_http_status",
                    http_status=response["http_status"],
                    tls_verified=response["tls_verified"],
                    elapsed_ms=response["elapsed_ms"],
                )
            )
        except Exception:
            report["checks"].append(
                check(
                    name,
                    "failed",
                    "probe_internal_error",
                    http_status=None,
                    tls_verified=False,
                    elapsed_ms=None,
                )
            )
    try:
        advertised = documents.get("api_version")
        if not isinstance(advertised, dict) or advertised.get("environment") != "development":
            raise ValueError("version_shape")
        version = identity(advertised)
        finished = time.time() if now is None else stamp
        report["observed_at"] = utc(finished)
        status_version, checks = catalog_status(documents.get("api_status"), now=finished)
        if version != status_version:
            raise ValueError("version_mismatch")
        report["version"] = version
        report["checks"].append(
            check("catalog_contract", "ok", "six_packages_and_nine_iso_releases")
        )
        report["checks"].extend(checks)
        report["metadata_state"] = (
            "healthy" if all(row["state"] == "ok" for row in checks) else "degraded"
        )
    except (ValueError, TypeError, KeyError, OverflowError) as error:
        allowed = {
            "version_shape",
            "version_mismatch",
            "catalog_shape",
            "timestamp_shape",
            "status_timestamp_stale",
        }
        report["checks"].append(
            check(
                "catalog_contract",
                "failed",
                str(error) if str(error) in allowed else "catalog_shape",
            )
        )
    states = {item["state"] for item in report["checks"]}
    requests_by_name = {item["name"]: item for item in report["checks"]}
    origin = requests_by_name.get("authenticated_origin", {})
    report["origin_availability"] = (
        "reachable" if origin.get("http_status") is not None else "unreachable"
    )
    report["api_availability"] = (
        "available"
        if all(
            requests_by_name.get(name, {}).get("http_status") == 200
            for name in ("api_version", "api_status")
        )
        else "unavailable"
    )
    report["state"] = (
        "failed" if "failed" in states else "degraded" if "degraded" in states else "ok"
    )
    return report


def write_report(report, directory, *, secrets=(), summary_path=None):
    directory.mkdir(parents=True, exist_ok=True)
    protected = sorted({value for value in secrets if value}, key=len, reverse=True)

    def redact(value):
        if isinstance(value, str):
            for secret in protected:
                value = value.replace(secret, "[redacted]")
            return value
        if isinstance(value, dict):
            return {key: redact(item) for key, item in value.items()}
        if isinstance(value, list):
            return [redact(item) for item in value]
        return value

    safe = redact(report)
    serialized = json.dumps(safe, indent=2, allow_nan=False)
    retained = [
        item for item in safe["checks"] if item.get("metadata_policy") == "retained_archive"
    ]
    support_html = "".join(
        f"<p><strong>Retained archive: {escape(item['name'])}.</strong> "
        f"{escape(item['support_notice'])}</p>"
        for item in retained
    )
    rows = "".join(
        f"<tr><th>{escape(item['name'])}</th><td>{escape(item['state'])}</td><td>{escape(item['reason'])}</td>"
        f"<td>{item.get('http_status') if item.get('http_status') is not None else '—'}</td></tr>"
        for item in safe["checks"]
    )
    version = safe.get("version")
    version_text = (
        f"Reported release {version['version']} · commit {version['commit']}"
        if version
        else "Release identity is unavailable."
    )
    html = (
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
        "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<title>SUDO development probe</title><style>body{font:16px system-ui;max-width:70rem;margin:2rem auto;padding:1rem}"
        "table{border-collapse:collapse;width:100%}th,td{text-align:left;border-bottom:1px solid #ccc;padding:.6rem}th{font-weight:600}</style>"
        f"<h1>Development probe: {escape(safe['state'])}</h1><p>Observed {escape(safe['observed_at'])}</p>"
        f"<p>Origin: {escape(safe['origin_availability'])} · API HTTP responses: {escape(safe['api_availability'])} · Metadata: {escape(safe['metadata_state'])}</p>"
        f"<p>{escape(version_text)}</p>"
        f"{support_html}"
        f"<p>{escape(safe['scope'])}</p><p>{escape(safe['publication'])}</p>"
        "<p>Metadata health combines the collector result with observation recency. "
        "Report age_seconds measures the age of that observation, not the upstream metadata issue date.</p>"
        "<p>Requested cadence: hourly. This is not continuous monitoring. Scheduling delays and missing runs are not successful observations.</p>"
        f"<table><caption>Observed checks</caption><thead><tr><th>Check</th><th>State</th><th>Reason</th><th>HTTP</th></tr></thead><tbody>{rows}</tbody></table></html>"
    )
    (directory / "status.json").write_text(serialized + "\n", encoding="utf-8")
    (directory / "status.html").write_text(html, encoding="utf-8")
    if summary_path is not None:

        def cell(value):
            return escape(str(value)).replace("|", "&#124;").replace("\n", " ").replace("\r", " ")

        attention = [item for item in safe["checks"] if item["state"] != "ok"]
        summary = (
            "### Development HTTPS observation\n\n"
            f"Result: **{cell(safe['state'])}** · Origin: **{cell(safe['origin_availability'])}** · "
            f"API: **{cell(safe['api_availability'])}** · Metadata: **{cell(safe['metadata_state'])}**\n\n"
            f"Observed: {cell(safe['observed_at'])}. {cell(version_text)}\n\n"
        )
        if attention:
            summary += "| Check requiring attention | State | Reason |\n| --- | --- | --- |\n"
            summary += "".join(
                f"| {cell(item['name'])} | {cell(item['state'])} | {cell(item['reason'])} |\n"
                for item in attention
            )
            summary += "\nThe workflow fails for a degraded or failed observation.\n\n"
        else:
            summary += "All observed checks passed.\n\n"
        for item in retained:
            summary += (
                f"**Retained archive: {cell(item['name'])}.** {cell(item['support_notice'])}\n\n"
            )
        summary += (
            f"{cell(safe['scope'])}\n\n"
            "Metadata health combines the collector result with observation recency. "
            "Report age_seconds measures the age of that observation, not the upstream metadata issue date.\n\n"
            "The private artifact contains the complete JSON and HTML report. "
            "Hourly scheduling is requested; delays and missing runs are not successful observations.\n"
        )
        with summary_path.open("a", encoding="utf-8") as output:
            output.write(summary)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("artifacts/development-probe"))
    parser.add_argument(
        "--summary", type=Path, help="Append the redacted observation to a job summary"
    )
    arguments = parser.parse_args(argv)
    username, password = (
        os.environ.get("SUDO_PROBE_USERNAME", ""),
        os.environ.get("SUDO_PROBE_PASSWORD", ""),
    )
    try:
        report = probe(username, password)
    except Exception:
        report = probe("", "")
        report["checks"] = [check("probe_execution", "failed", "probe_internal_error")]
    encoded = (
        base64.b64encode((username + ":" + password).encode()).decode()
        if username and password
        else ""
    )
    try:
        write_report(
            report,
            arguments.output,
            secrets=(username, password, encoded),
            summary_path=arguments.summary,
        )
    except (OSError, ValueError):
        print("Probe report could not be written.")
        return 2
    print(f"Development probe: {report['state']}; checks={len(report['checks'])}.")
    return 0 if report["state"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
