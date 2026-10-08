"""Real, bounded platform rebuild inside the explicitly guarded recovery guest.

Raw installation output and credentials never leave the private guest. This
checks one native APT suite and one official ISO; it is not a capacity benchmark.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import tomllib
import traceback
import urllib.error
import urllib.parse
import urllib.request

import recovery_bundle as recovery

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
from observability_readiness import safe_summary as safe_activation_readiness

BASE = Path("/root/recovery-ci")
SOURCE = BASE / "source"
PYTHON = "/opt/sudo/current/.venv/bin/python"
DATABASE = Path("/var/lib/sudo-mirror/state.sqlite3")
ISO = "ubuntu-22.04-server-amd64"
ISO_CONFIG = Path("/etc/sudo-mirror/iso.toml")
GIB = 1024**3
MONITORING = ("prometheus.service", "prometheus-node-exporter.service", "grafana-server.service")
MONITORING_READY = (
    ("prometheus", "http://127.0.0.1:9090/-/ready", False),
    ("node-exporter", "http://127.0.0.1:9100/metrics", False),
    ("grafana", "http://127.0.0.1:3000/api/health", True),
)
ACTIVATION_PHASES = {
    "arguments",
    "profile_guard",
    "prerequisites",
    "lock",
    "storage",
    "credentials",
    "units",
    "prometheus_config",
    "service_start",
    "http_readiness",
    "listeners",
    "grafana_verification",
}
IMAGES = {
    "iso": (Path("/var/lib/sudo-storage/iso.ext4"), Path("/srv/mirror"), 4 * GIB),
    "apt": (Path("/var/lib/sudo-storage/apt-cache.ext4"), Path("/var/cache/sudoapt"), GIB),
    "metrics": (Path("/var/lib/sudo-storage/metrics.ext4"), Path("/var/lib/sudometrics"), GIB // 2),
}


class StorageFailure(recovery.RecoveryError):
    def __init__(self, name, expected, identity):
        super().__init__("platform_image_not_reserved")
        self.storage = {
            "image": name,
            "expected_bytes": expected,
            "logical_bytes": identity.st_size,
            "allocated_bytes": identity.st_blocks * 512,
        }


class TransportFailure(recovery.RecoveryError):
    def __init__(self, url, error):
        super().__init__("platform_http_transport_failed")
        parsed = urllib.parse.urlsplit(url)
        self.transport = {
            "endpoint": {3000: "grafana", 9090: "prometheus", 9100: "node-exporter"}.get(
                parsed.port, "platform-https" if parsed.scheme == "https" else "platform-http"
            ),
            "error_type": type(error.reason).__name__,
        }
        code = getattr(error.reason, "errno", None)
        if type(code) is int and 0 <= code <= 65535:
            self.transport["errno"] = code


class MonitoringReadinessFailure(recovery.RecoveryError):
    def __init__(self, attempts, last, units):
        super().__init__("monitoring_http_not_ready_after_reboot")
        self.readiness = {"attempts": attempts, "last": last, "units": units}


class MonitoringActivationFailure(recovery.RecoveryError):
    def __init__(self, stderr, *, exit_code=None, timed_out=False, stdout=None):
        super().__init__("platform_observability_activate_failed")
        self.bootstrap = {
            "outcome": "timeout" if timed_out else "nonzero_exit",
            "snapshot_after_failure": True,
            "http_status_only": True,
        }
        if type(exit_code) is int and 1 <= exit_code <= 255:
            self.bootstrap["exit_code"] = exit_code
        # Child output may contain credentials. Only the bounded EXIT marker
        # crosses the boundary; an absent marker remains an unknown phase.
        if isinstance(stderr, bytes):
            markers = re.findall(
                rb"^SUDO_OBSERVABILITY_DIAGNOSTIC phase=([a-z_]{1,32}) attempt=([0-9]{1,2}) exit=([0-9]{1,3})$",
                stderr[-4096:],
                re.MULTILINE,
            )
            if markers:
                phase, attempt, code = markers[-1]
                if (
                    phase.decode() in ACTIVATION_PHASES
                    and 0 <= int(attempt) <= 45
                    and 1 <= int(code) <= 255
                    and int(code) == exit_code
                    and not timed_out
                ):
                    self.bootstrap.update(phase=phase.decode(), attempt=int(attempt))
        self.activation_readiness = {}
        if isinstance(stdout, bytes):
            summaries = re.findall(
                rb"^SUDO_OBSERVABILITY_READINESS (\{[^\r\n]{1,4096}\})$",
                stdout[-8192:],
                re.MULTILINE,
            )
            if len(summaries) == 1:
                try:
                    self.activation_readiness = safe_activation_readiness(json.loads(summaries[0]))
                except (ValueError, UnicodeError):
                    pass
        if self.activation_readiness:
            self.bootstrap["readiness_method"] = "resident_deadline"
        try:
            self.readiness = monitoring_failure_snapshot()
        except Exception:
            self.readiness = {
                "attempts": {},
                "last": {
                    label: {"reason": "diagnostic_unavailable"} for label, _, _ in MONITORING_READY
                },
                "units": {},
            }


def require(condition, reason):
    if not condition:
        raise recovery.RecoveryError(reason)


def run(arguments, *, timeout=120, reason="platform_command_failed", input=None):
    result = subprocess.run(arguments, input=input, capture_output=True, timeout=timeout)
    require(result.returncode == 0, reason)
    return result.stdout


def profile_script(name, mode, commit, timeout=1800):
    arguments = [
        "bash",
        str(SOURCE / "deploy" / name),
        mode,
        "--profile",
        "ci-reduced",
        "--commit",
        commit,
    ]
    if name == "observability-bootstrap.sh" and mode == "--activate":
        try:
            result = subprocess.run(arguments, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise MonitoringActivationFailure(
                error.stderr, timed_out=True, stdout=error.stdout
            ) from None
        if result.returncode:
            raise MonitoringActivationFailure(
                result.stderr, exit_code=result.returncode, stdout=result.stdout
            )
    else:
        run(
            arguments,
            timeout=timeout,
            reason="platform_" + name.split("-")[0] + "_" + mode.removeprefix("--") + "_failed",
        )


def storage():
    result = {"root_free_bytes": shutil.disk_usage("/").free, "filesystems": {}}
    require(result["root_free_bytes"] >= 2 * GIB, "platform_system_reserve_consumed")
    for name, (image, mount, size) in IMAGES.items():
        identity = image.stat()
        reserved = (
            not image.is_symlink() and identity.st_size == size and identity.st_blocks * 512 >= size
        )
        if not reserved:
            raise StorageFailure(name, size, identity)
        require(os.path.ismount(mount), "platform_filesystem_not_mounted")
        used = shutil.disk_usage(mount)
        result["filesystems"][name] = {
            "image_bytes": size,
            "allocated_bytes": identity.st_blocks * 512,
            "total_bytes": used.total,
            "free_bytes": used.free,
        }
    return result


def verify_unstarted():
    for name in (*MONITORING, "apt-cacher-ng.service"):
        state = (
            run(["systemctl", "show", name, "--property=ActiveState", "--value"]).decode().strip()
        )
        enabled = (
            run(["systemctl", "show", name, "--property=UnitFileState", "--value"]).decode().strip()
        )
        require(
            state == "inactive" and enabled in ("disabled", "masked"),
            "platform_service_started_before_restore",
        )
    require(
        not Path("/var/lib/sudometrics/grafana/grafana.db").exists(),
        "grafana_database_initialized_before_restore",
    )
    require(
        not Path("/etc/sudo-mirror/runtime-enabled").exists(),
        "application_runtime_started_before_restore",
    )
    return {
        "services_stopped_and_disabled": True,
        "grafana_database_absent": True,
        "storage": storage(),
    }


def configure(commit):
    require(
        not Path("/usr/local/bin/tunasync").exists(), "unexpected_executor_before_ci_configuration"
    )
    run(
        [
            "python3",
            str(SOURCE / "scripts/prepare_tunasync_test.py"),
            "--output",
            "/usr/local/bin/tunasync",
        ],
        timeout=180,
    )
    Path("/usr/local/bin/tunasync").chmod(0o755)
    profile_script("apt-bootstrap.sh", "--configure", commit)
    profile_script("observability-bootstrap.sh", "--configure", commit)
    profile_script("configure-mirror-runtime.sh", "--apply", commit)
    routes = json.loads(run(["ip", "-j", "route", "show", "default"]))
    interfaces = {route.get("dev") for route in routes}
    require(len(interfaces) == 1, "ci_network_interface_ambiguous")
    interface = interfaces.pop()
    require(
        isinstance(interface, str)
        and interface != "lo"
        and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface),
        "ci_network_interface_invalid",
    )
    environment = Path("/etc/sudo-mirror/app.env")
    require(
        "SUDO_NETWORK_INTERFACES=" not in environment.read_text(),
        "ci_network_setting_already_present",
    )
    with environment.open("a") as target:
        target.write("SUDO_NETWORK_INTERFACES=" + interface + "\n")
    run(["systemctl", "restart", "sudo-api.service", "nginx.service"])
    return verify_unstarted()


def endpoint_identity():
    addresses = {
        entry[4][0]
        for entry in socket.getaddrinfo("dev.sudo.kevin.moe", 443, type=socket.SOCK_STREAM)
    }
    require(addresses == {"127.0.0.1"}, "private_guest_https_identity_invalid")


def basic(username, password):
    return "Basic " + base64.b64encode((username + ":" + password).encode()).decode()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(url, *, authenticated=False, monitoring=False, headers=None, timeout=180):
    selected = dict(headers or {})
    if monitoring:
        require(url.startswith("http://127.0.0.1:3000/"), "grafana_endpoint_invalid")
        selected["Host"] = "localhost:3000"
        if authenticated:
            secret = (
                Path("/etc/sudo-observability/secrets/grafana-admin-password").read_text().strip()
            )
            selected["Authorization"] = basic("sudo-admin", secret)
    elif authenticated:
        require(url.startswith("https://dev.sudo.kevin.moe/"), "private_https_endpoint_invalid")
        endpoint_identity()
        credentials = json.loads((BASE / "auth.json").read_text())
        selected["Authorization"] = basic(credentials["username"], credentials["password"])
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        return opener.open(urllib.request.Request(url, headers=selected), timeout=timeout)
    except urllib.error.HTTPError:
        raise
    except urllib.error.URLError as error:
        if isinstance(error.reason, ssl.SSLCertVerificationError):
            raise
        raise TransportFailure(url, error) from None


def monitoring_failure_snapshot():
    """Observe fixed local services once after failure; never repair or read bodies."""

    def memory_events(name, group):
        if group != "/system.slice/" + name:
            return {}
        descriptors = []
        try:
            import stat

            directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            descriptor = os.open("/", directory_flags)
            descriptors.append(descriptor)
            for component in ("sys", "fs", "cgroup", "system.slice", name):
                descriptor = os.open(component, directory_flags, dir_fd=descriptor)
                descriptors.append(descriptor)
            descriptor = os.open(
                "memory.events",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                dir_fd=descriptor,
            )
            descriptors.append(descriptor)
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return {}
            data = os.read(descriptor, 4097)
            if len(data) > 4096:
                return {}
            counts = {}
            for row in data.splitlines():
                field, _, value = row.partition(b" ")
                if field not in (b"oom", b"oom_kill"):
                    continue
                key = field.decode("ascii")
                if key in counts or not re.fullmatch(rb"[0-9]{1,7}", value) or int(value) > 1000000:
                    return {}
                counts[key] = int(value)
            return counts if set(counts) == {"oom", "oom_kill"} else {}
        except (OSError, ValueError, AttributeError):
            return {}
        finally:
            for descriptor in reversed(descriptors):
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    evidence = {"attempts": {}, "last": {}, "units": {}}
    enums = {
        "ActiveState": {
            "active",
            "inactive",
            "failed",
            "activating",
            "deactivating",
            "reloading",
            "maintenance",
        },
        "SubState": {
            "running",
            "dead",
            "failed",
            "start",
            "start-pre",
            "start-post",
            "auto-restart",
            "stop",
            "stop-sigterm",
            "stop-sigkill",
        },
        "Result": {
            "success",
            "exit-code",
            "signal",
            "timeout",
            "core-dump",
            "watchdog",
            "start-limit-hit",
            "resources",
            "protocol",
            "assert",
            "condition",
            "oom-kill",
        },
    }
    for name in MONITORING:
        fields = {}
        evidence["units"][name] = fields
        try:
            result = subprocess.run(
                [
                    "systemctl",
                    "show",
                    name,
                    "--property=ActiveState,SubState,Result,ExecMainStatus,NRestarts,"
                    "ExecMainStartTimestampMonotonic,MemoryCurrent,MemoryPeak,ControlGroup",
                ],
                capture_output=True,
                text=True,
                timeout=3,
            )
            fields["query_result"] = "ok" if result.returncode == 0 else "nonzero_exit"
            if result.returncode == 0:
                rows = result.stdout[:4096].split("\n")
                if len(result.stdout) >= 4096:
                    rows.pop()  # Do not interpret a possibly truncated property.
                properties = {}
                for row in rows:
                    field, separator, value = row.removesuffix("\r").partition("=")
                    if separator:
                        properties[field] = value if field not in properties else None
                for field, value in properties.items():
                    if not isinstance(value, str):
                        continue
                    if field in enums and value in enums[field]:
                        fields[field] = value
                    elif (
                        field == "ExecMainStatus"
                        and re.fullmatch(r"[0-9]{1,3}", value)
                        and int(value) <= 255
                    ):
                        fields[field] = value
                    elif (
                        field == "NRestarts"
                        and re.fullmatch(r"[0-9]{1,7}", value)
                        and int(value) <= 1000000
                    ):
                        fields[field] = value
                    elif (
                        field in {"MemoryCurrent", "MemoryPeak"}
                        and re.fullmatch(r"[0-9]{1,11}", value)
                        and int(value) <= 64 * GIB
                    ):
                        fields[field] = int(value)
                started = properties.get("ExecMainStartTimestampMonotonic")
                if isinstance(started, str) and re.fullmatch(r"[0-9]{1,20}", started):
                    now = time.monotonic_ns() // 1000
                    if 0 < int(started) <= now:
                        age = (now - int(started)) // 1000000
                        if age <= 365 * 86400:
                            fields["ExecMainStartAgeSeconds"] = age
                counts = memory_events(name, properties.get("ControlGroup"))
                if counts:
                    fields["memory_events"] = counts
        except subprocess.TimeoutExpired:
            fields["query_result"] = "timeout"
        except Exception:
            # Diagnostics must neither replace the activation failure nor export
            # exception text, argv, unit properties or the service journal.
            fields["query_result"] = "unavailable"
    for label, url, grafana in MONITORING_READY:
        evidence["attempts"][label] = 1
        try:
            with request(url, monitoring=grafana, timeout=2) as response:
                evidence["last"][label] = {"http_status": response.status}
        except urllib.error.HTTPError as error:
            evidence["last"][label] = {"http_status": error.code}
            error.close()
        except TransportFailure as error:
            transport = {"endpoint": label}
            if error.transport.get("error_type") in {
                "TimeoutError",
                "ConnectionRefusedError",
                "ConnectionResetError",
                "OSError",
                "gaierror",
                "str",
            }:
                transport["error_type"] = error.transport["error_type"]
            if "errno" in error.transport:
                transport["errno"] = error.transport["errno"]
            evidence["last"][label] = transport
        except TimeoutError:
            evidence["last"][label] = {"endpoint": label, "error_type": "TimeoutError"}
        except Exception:
            evidence["last"][label] = {"reason": "diagnostic_unavailable"}
    return evidence


def wait_monitoring_ready(*, timeout=180, interval=2):
    deadline = time.monotonic() + timeout
    attempts = {label: 0 for label, _, _ in MONITORING_READY}
    pending = {label: (url, database) for label, url, database in MONITORING_READY}
    last = {}
    while pending and time.monotonic() < deadline:
        for label, (url, database) in list(pending.items()):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            attempts[label] += 1
            try:
                with request(url, monitoring=database, timeout=min(3, remaining)) as response:
                    content = response.read(1024 * 1024 + 1)
                    healthy = response.status == 200 and 0 < len(content) <= 1024 * 1024
                    if healthy and database:
                        body = json.loads(content)
                        healthy = isinstance(body, dict) and body.get("database") == "ok"
                    if healthy:
                        del pending[label]
                        last.pop(label, None)
                    else:
                        last[label] = {"reason": "unhealthy_readiness_response"}
            except TransportFailure as error:
                last[label] = error.transport
            except urllib.error.HTTPError as error:
                last[label] = {"http_status": error.code}
                error.close()
            except (TimeoutError, json.JSONDecodeError):
                last[label] = {"reason": "readiness_timeout_or_invalid_json"}
        if pending:
            time.sleep(max(0, min(interval, deadline - time.monotonic())))
    if pending:
        units = {}
        for name in MONITORING:
            result = subprocess.run(
                [
                    "systemctl",
                    "show",
                    name,
                    "--property=ActiveState,SubState,Result,ExecMainStatus",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            # Only bounded enums and an exit code; raw service output never enters evidence.
            allowed = {"ActiveState", "SubState", "Result", "ExecMainStatus"}
            units[name] = {}
            for row in result.stdout.splitlines():
                field, separator, value = row.partition("=")
                if separator and field in allowed and re.fullmatch(r"[a-z0-9-]{1,32}", value):
                    units[name][field] = value
        raise MonitoringReadinessFailure(attempts, last, units)
    return {
        "http_ready": list(attempts),
        "attempts": attempts,
        "services_restarted_by_check": False,
    }


def json_request(url, **kwargs):
    with request(url, **kwargs) as response:
        require(response.status == 200, "platform_http_status_invalid")
        return json.load(response)


def credentials_restored():
    expected = json.loads((BASE / "expected.json").read_text())["configuration"]
    for name in ("grafana-admin-password", "grafana-secret-key"):
        path = Path(recovery.ENTRIES[name].path)
        require(
            hashlib.sha256(path.read_bytes()).hexdigest() == expected[name],
            "grafana_restored_credential_differs",
        )


def monitoring_status(*, restored=False):
    if restored:
        credentials_restored()
    try:
        request("http://127.0.0.1:3000/api/search", monitoring=True)
    except urllib.error.HTTPError as error:
        require(error.code == 401, "grafana_unauthenticated_response_invalid")
    else:
        raise recovery.RecoveryError("grafana_anonymous_access_enabled")
    datasource = json_request(
        "http://127.0.0.1:3000/api/datasources/uid/sudo-prometheus",
        monitoring=True,
        authenticated=True,
    )
    dashboard = json_request(
        "http://127.0.0.1:3000/api/dashboards/uid/sudo-development-node",
        monitoring=True,
        authenticated=True,
    )
    require(
        datasource["url"] == "http://127.0.0.1:9090" and datasource["access"] == "proxy",
        "grafana_datasource_invalid",
    )
    require(dashboard["dashboard"]["uid"] == "sudo-development-node", "grafana_dashboard_missing")
    for _ in range(40):
        targets = json_request("http://127.0.0.1:9090/api/v1/targets")["data"]["activeTargets"]
        if len(targets) == 2 and all(
            item["health"] == "up" and not item["lastError"] for item in targets
        ):
            break
        time.sleep(3)
    else:
        raise recovery.RecoveryError("prometheus_targets_not_up")
    queries = {}
    for query in (
        "node_memory_MemAvailable_bytes",
        "node_network_receive_bytes_total",
        'scrape_samples_scraped{job="node"}',
    ):
        url = (
            "http://127.0.0.1:3000/api/datasources/proxy/uid/sudo-prometheus/api/v1/query?"
            + urllib.parse.urlencode({"query": query})
        )
        series = json_request(url, monitoring=True, authenticated=True)["data"]["result"]
        require(bool(series), "grafana_proxied_metric_missing")
        queries[query] = len(series)
        if query.startswith("scrape_samples_scraped"):
            require(0 < float(series[0]["value"][1]) < 2000, "node_sample_budget_exceeded")
    listeners = run(["ss", "-lntH"]).decode().splitlines()
    for port in (3142, 8081, 9090, 9100, 3000):
        addresses = [
            line.split()[3] for line in listeners if line.split()[3].endswith(":" + str(port))
        ]
        require(addresses == ["127.0.0.1:" + str(port)], "private_service_listener_not_loopback")
    return {
        "unauthenticated_grafana_status": 401,
        "authenticated_dashboard_and_datasource": True,
        "old_grafana_credentials_authenticated": restored,
        "prometheus_targets_up": len(targets),
        "grafana_proxied_metric_series": queries,
        "private_listeners_loopback_only": True,
        "storage": storage(),
    }


def activate_source(commit):
    # No application samplers run before fixture seeding; real monitoring uses
    # its own databases and the actual generated credentials that export backs up.
    profile_script("apt-bootstrap.sh", "--activate", commit)
    profile_script("observability-bootstrap.sh", "--activate", commit)
    return monitoring_status()


def restore_packages(commit):
    endpoint_identity()
    profile_script("apt-bootstrap.sh", "--activate", commit)
    run(["systemctl", "reload", "nginx.service"])
    from ci_recovery_apt import validate

    return {"native_apt": validate(), "storage": storage()}


def application(arguments, *, timeout=120):
    return json.loads(
        run(
            [
                "runuser",
                "-u",
                "sudo-app",
                "--",
                "env",
                "SUDO_DB_PATH=" + str(DATABASE),
                "SUDO_PUBLIC_BASE_URL=https://dev.sudo.kevin.moe",
                PYTHON,
                "-m",
                "sudo_mirror",
                *arguments,
            ],
            timeout=timeout,
            reason="platform_application_operation_failed",
        )
    )


def publication():
    with sqlite3.connect(DATABASE) as database:
        database.row_factory = sqlite3.Row
        row = database.execute(
            "SELECT r.download_url,r.bytes,r.state,r.provenance,c.sha256,c.filename,c.signer_fingerprint "
            "FROM releases r JOIN iso_candidates c ON c.release_id=r.id AND c.fingerprint=r.published_fingerprint "
            "WHERE r.id=?",
            (ISO,),
        ).fetchone()
    require(
        row is not None and row["state"] == "UP_TO_DATE" and row["provenance"] == "upstream",
        "official_iso_not_published",
    )
    require(
        0 < row["bytes"] <= 3 * GIB and row["signer_fingerprint"],
        "official_iso_verification_missing",
    )
    return dict(row)


def verify_iso_http(*, full):
    endpoint_identity()
    item = publication()
    require(
        item["download_url"].startswith("https://dev.sudo.kevin.moe/iso/")
        and "/fixtures/" not in item["download_url"],
        "official_iso_url_invalid",
    )
    try:
        request(item["download_url"])
    except urllib.error.HTTPError as error:
        require(error.code == 401, "iso_authentication_boundary_invalid")
    else:
        raise recovery.RecoveryError("iso_authentication_missing")
    headers = {} if full else {"Range": "bytes=0-65535"}
    digest, prefix, count = hashlib.sha256(), hashlib.sha256(), 0
    with request(item["download_url"], authenticated=True, headers=headers) as response:
        require(response.status == (200 if full else 206), "official_iso_http_status_invalid")
        while chunk := response.read(1024 * 1024):
            digest.update(chunk)
            if count < 65536:
                prefix.update(chunk[: 65536 - count])
            count += len(chunk)
            require(
                count <= (item["bytes"] if full else 65536),
                "iso_http_payload_exceeds_expected_size",
            )
    if full:
        require(
            count == item["bytes"] and digest.hexdigest() == item["sha256"],
            "official_https_full_checksum_mismatch",
        )
        recovery.atomic_write(
            BASE / "official-iso.json",
            json.dumps({"publication": item, "prefix_sha256": prefix.hexdigest()}).encode(),
        )
    else:
        expected = json.loads((BASE / "official-iso.json").read_text())
        require(
            item == expected["publication"]
            and count == 65536
            and digest.hexdigest() == expected["prefix_sha256"],
            "official_iso_changed_after_reboot",
        )
    status = json_request("https://dev.sudo.kevin.moe/api/v1/status", authenticated=True)
    selected = next(row for row in status["releases"] if row["id"] == ISO)
    require(
        selected["download_url"] == item["download_url"] and selected["provenance"] == "upstream",
        "api_does_not_advertise_verified_upstream_iso",
    )
    return {
        "release": ISO,
        "provenance": "upstream",
        "iso_bytes": item["bytes"],
        "sha256": item["sha256"],
        "http_bytes_verified": count,
        "full_https_sha256_verified": full,
        "authenticated_status": 200 if full else 206,
        "unauthenticated_status": 401,
    }


def queue_evidence():
    with sqlite3.connect(DATABASE) as database:
        database.row_factory = sqlite3.Row
        return {
            table: {row["id"]: dict(row) for row in database.execute(f"SELECT * FROM {table}")}
            for table in ("jobs", "job_attempts")
        }


def refill_worker_once(expected):
    # A restored, disabled fixture remains real queue history. Accept its known
    # rejection only after proving the exact attempt; never ignore unit errors.
    with ISO_CONFIG.open("rb") as source:
        policy = tomllib.load(source)
    require(
        policy.get("enabled_transfers") == [ISO] and policy.get("fixture") is False,
        "unexpected_refill_worker_policy",
    )
    before = queue_evidence()
    result = subprocess.run(
        ["systemctl", "start", "sudo-iso-worker.service"],
        capture_output=True,
        timeout=1900,
    )
    if result.returncode == 0:
        return {"result": "unit_succeeded"}
    unit = dict(
        line.split("=", 1)
        for line in run(
            [
                "systemctl",
                "show",
                "sudo-iso-worker.service",
                "-p",
                "Result,ExecMainCode,ExecMainStatus",
            ],
            reason="official_iso_worker_state_unavailable",
        )
        .decode()
        .splitlines()
        if "=" in line
    )
    after = queue_evidence()
    reason = "official_iso_worker_failed"
    require(
        result.returncode == 1
        and unit == {"Result": "exit-code", "ExecMainCode": "1", "ExecMainStatus": "1"},
        reason,
    )
    previous_attempts, attempts = before["job_attempts"], after["job_attempts"]
    added = set(attempts) - set(previous_attempts)
    require(
        len(added) == 1
        and all(attempts.get(key) == row for key, row in previous_attempts.items())
        and set(before["jobs"]) == set(after["jobs"]),
        reason,
    )
    attempt = attempts[added.pop()]
    job_id = attempt["job_id"]
    allowed = {
        expected["jobs"]["running"]: "debian-12-dvd-1-amd64",
        expected["jobs"]["queued"]: "debian-13-dvd-1-amd64",
    }
    require(job_id in allowed and job_id in before["jobs"], reason)
    old, job = before["jobs"][job_id], after["jobs"][job_id]
    require(
        all(after["jobs"][key] == row for key, row in before["jobs"].items() if key != job_id)
        and all(
            job[key] == old[key]
            for key in ("id", "release_id", "fingerprint", "provenance", "queued_at")
        )
        and job["release_id"] == allowed[job_id]
        and job["provenance"] == "fixture"
        and old["state"] in ("queued", "retry_wait")
        and old["available_at"] <= attempt["started_at"]
        and job["state"] == "retry_wait"
        and job["attempts"] == old["attempts"] + 1
        and job["last_error"] == "transfer_failed"
        and job["started_at"] == attempt["started_at"]
        and isinstance(attempt["finished_at"], (int, float))
        and job["available_at"] > attempt["finished_at"] >= attempt["started_at"]
        and all(
            job[key] is None
            for key in (
                "finished_at",
                "lease_owner",
                "lease_token",
                "lease_expires_at",
                "heartbeat_at",
            )
        )
        and attempt["outcome"] == "failed"
        and attempt["error_code"] == "transfer_failed"
        and all(
            attempt[key] is None
            for key in ("transferred_at", "verified_at", "publishing_at", "engine")
        ),
        reason,
    )
    return {
        "result": "expected_disabled_fixture_rejected",
        "job_id": job_id,
        "release_id": job["release_id"],
        "provenance": "fixture",
        "attempt_id": attempt["id"],
        "attempts": job["attempts"],
        "outcome": attempt["outcome"],
        "error_code": attempt["error_code"],
        "state": job["state"],
        "previous_history_unchanged": True,
    }


def refill_iso(commit):
    config = ISO_CONFIG
    text = config.read_text()
    require(
        "enabled_transfers = []" in text and "fixture = false" in text,
        "unexpected_restored_iso_policy",
    )
    config.write_text(
        text.replace("enabled_transfers = []", f'enabled_transfers = ["{ISO}"]').replace(
            "timeout_seconds = 14400", "timeout_seconds = 1800"
        )
    )
    profile_script("configure-mirror-runtime.sh", "--activate", commit)
    discovered = application(["iso", "discover", "--release", ISO], timeout=180)
    expected = json.loads((BASE / "expected.json").read_text())
    worker_attempts = []
    # Keep every recovered fixture job and attempt. The genuine global worker
    # can reject disabled fixture jobs before reaching the new upstream job.
    for _ in range(4):
        with sqlite3.connect(DATABASE) as database:
            if (
                database.execute("SELECT state FROM releases WHERE id=?", (ISO,)).fetchone()[0]
                == "UP_TO_DATE"
            ):
                break
        try:
            worker_attempts.append(refill_worker_once(expected))
        except subprocess.TimeoutExpired:
            run(["systemctl", "stop", "sudo-iso-worker.service"])
            raise recovery.RecoveryError("official_iso_worker_timeout") from None
    publication()
    with sqlite3.connect(DATABASE) as database:
        for job_id in expected["jobs"].values():
            require(
                database.execute("SELECT provenance FROM jobs WHERE id=?", (job_id,)).fetchone()
                == ("fixture",),
                "fixture_job_history_removed",
            )
    # Storage observations are genuine and are needed before the API advertises
    # URLs on required mounts. This runs only after original fixture assertions.
    run(["systemctl", "start", "sudo-monitor.service"], timeout=90)
    return {
        "discovery": discovered,
        "worker_attempts": worker_attempts,
        "publication": verify_iso_http(full=True),
        "fixture_job_history_retained": True,
        "storage": storage(),
    }


def restore_monitoring(commit):
    credentials_restored()
    require(
        not Path("/var/lib/sudometrics/grafana/grafana.db").exists(),
        "grafana_started_before_old_credentials_restored",
    )
    profile_script("observability-bootstrap.sh", "--activate", commit)
    monitored = monitoring_status(restored=True)
    run(["systemctl", "start", "sudo-packages.service"], timeout=600)
    sampled = verify_network_sampling(require_baseline=True)
    run(
        [
            "systemctl",
            "enable",
            "--now",
            "sudo-monitor.timer",
            "sudo-packages.timer",
            "sudo-metrics.timer",
        ]
    )
    return {"monitoring": monitored, "sampled_network_throughput": sampled}


def verify_network_sampling(*, require_baseline=False):
    endpoint = "https://dev.sudo.kevin.moe/api/v1/metrics/history"
    run(["systemctl", "start", "sudo-metrics.service"], timeout=90)
    first = json_request(endpoint, authenticated=True)["network"]
    if require_baseline:
        require(
            first["collector"]["state"] == "baseline", "restored_network_baseline_was_not_fresh"
        )

    def count_samples():
        with sqlite3.connect(DATABASE) as connection:
            return connection.execute(
                "SELECT COALESCE(SUM(samples),0) FROM network_daily"
            ).fetchone()[0]

    previous = count_samples()
    discarded = []
    # Real elapsed time and exporter counters. Midnight/gap intervals correctly
    # reset the baseline; permit one further real interval instead of forcing it.
    for _ in range(2):
        time.sleep(60)
        run(["systemctl", "start", "sudo-metrics.service"], timeout=90)
        second = json_request(endpoint, authenticated=True)["network"]
        if second["collector"]["state"] == "observed":
            break
        discarded.append(second["collector"]["reason"])
        require(
            second["collector"]["reason"] in ("midnight_boundary", "sample_gap", "clock_changed"),
            "network_sampler_unavailable",
        )
    require(second["collector"]["state"] == "observed", "real_network_interval_not_observed")
    samples = count_samples() - previous
    require(samples > 0, "real_network_sample_not_persisted")
    return {
        "first_state": first["collector"]["state"],
        "collector": second["collector"],
        "new_runtime_samples": samples,
        "scope": second["scope"],
        "discarded_interval_reasons": discarded,
        "historical_fixture_peak_not_treated_as_current_measurement": True,
    }


def verify_reboot():
    from ci_recovery_apt import verify_cached

    return {
        "monitoring_readiness": wait_monitoring_ready(),
        "monitoring": monitoring_status(restored=True),
        "native_apt": verify_cached(),
        "iso": verify_iso_http(full=False),
        "sampled_network_throughput": verify_network_sampling(),
        "storage": storage(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation",
        choices=(
            "configure",
            "verify-unstarted",
            "activate-source",
            "packages",
            "iso",
            "monitoring",
            "verify-reboot",
        ),
    )
    parser.add_argument("--commit", required=True)
    arguments = parser.parse_args()
    os.umask(0o077)
    try:
        recovery.verify_host("ci-reduced", arguments.commit)
        operations = {
            "configure": lambda: configure(arguments.commit),
            "verify-unstarted": verify_unstarted,
            "activate-source": lambda: activate_source(arguments.commit),
            "packages": lambda: restore_packages(arguments.commit),
            "iso": lambda: refill_iso(arguments.commit),
            "monitoring": lambda: restore_monitoring(arguments.commit),
            "verify-reboot": verify_reboot,
        }
        result = operations[arguments.operation]()
        print(
            json.dumps(
                {
                    "operation": arguments.operation,
                    "result": "ok",
                    "profile": "ci-reduced",
                    **result,
                }
            )
        )
        return 0
    except Exception as error:
        reason = (
            str(error)
            if isinstance(error, recovery.RecoveryError)
            else "platform_validation_failed"
        )
        if isinstance(error, urllib.error.URLError) and isinstance(
            error.reason, ssl.SSLCertVerificationError
        ):
            code = getattr(error.reason, "verify_code", None)
            reason = "tls_certificate_verification_failed"
            if type(code) is int and 0 <= code <= 9999:
                reason += "_" + str(code)
        frames = traceback.extract_tb(error.__traceback__)
        local = [frame for frame in frames if frame.filename == __file__]
        print(
            json.dumps(
                {
                    "operation": arguments.operation,
                    "result": "failed",
                    "reason": reason,
                    "error_type": type(error).__name__,
                    "script_line": local[-1].lineno if local else None,
                    **({"storage": error.storage} if isinstance(error, StorageFailure) else {}),
                    **(
                        {"transport": error.transport}
                        if isinstance(error, TransportFailure)
                        else {}
                    ),
                    **(
                        {"readiness": error.readiness}
                        if isinstance(
                            error, (MonitoringReadinessFailure, MonitoringActivationFailure)
                        )
                        else {}
                    ),
                    **(
                        {"bootstrap": error.bootstrap}
                        if isinstance(error, MonitoringActivationFailure)
                        else {}
                    ),
                    **(
                        {"activation_readiness": error.activation_readiness}
                        if isinstance(error, MonitoringActivationFailure)
                        and error.activation_readiness
                        else {}
                    ),
                }
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
