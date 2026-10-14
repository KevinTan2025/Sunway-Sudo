"""Credential-free observations of the fixed DEV public TCP management boundary."""

import base64
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

HOST = "45.77.174.139"
HOST_KEY_PIN = "SHA256:0dquf6aMrL//N7WzH03C7iVFOpDGZiJQKB/mnlcf4jM"
WORKFLOW_NAME = "Probe DEV management boundary"
KEYSCAN = "/usr/bin/ssh-keyscan"
OUTPUT = Path("boundary-artifact/boundary.json")
PLATFORM = sys.platform
PROBE_SECONDS = 18
KEYSCAN_OUTPUT_LIMIT = 1024


def utc(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat().replace("+00:00", "Z")


def runtime_identity(environment):
    fields = {
        "nonce": ("SUDO_MANAGEMENT_NONCE", r"[0-9a-f]{32}"),
        "source_commit": ("GITHUB_SHA", r"[0-9a-f]{40}"),
        "run_id": ("GITHUB_RUN_ID", r"[1-9][0-9]{0,19}"),
        "run_attempt": ("GITHUB_RUN_ATTEMPT", r"[1-9][0-9]{0,5}"),
    }
    identity = {}
    for name, (variable, pattern) in fields.items():
        value = environment.get(variable, "")
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError("invalid_runner_identity_or_nonce")
        identity[name] = value
    if (
        environment.get("GITHUB_ACTIONS") != "true"
        or environment.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or environment.get("RUNNER_OS") != "Linux"
        or environment.get("GITHUB_REPOSITORY") != "KevinTan2025/Sunway-Sudo"
        or environment.get("GITHUB_WORKFLOW") != WORKFLOW_NAME
        or PLATFORM != "linux"
    ):
        raise ValueError("github_hosted_linux_runner_required")
    return {**identity, "workflow": WORKFLOW_NAME, "runner_environment": "github-hosted"}


def tcp_observation(port, deadline):
    if port not in (22, 2222):
        raise ValueError("only_fixed_management_ports_permitted")
    started = time.monotonic()
    result = {"port": port, "state": "error", "reason": "tcp_error"}
    remaining = deadline - started
    if remaining <= 0:
        return {**result, "state": "not_run", "reason": "probe_deadline_exceeded", "elapsed_ms": 0}
    connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        connection.settimeout(min(4 if port == 22 else 6, remaining))
        connection.connect((HOST, port))
        result.update(state="open", reason="tcp_connected")
    except ConnectionRefusedError:
        result.update(state="refused", reason="tcp_connection_refused")
    except (TimeoutError, socket.timeout):
        result.update(state="timeout", reason="tcp_connect_timeout")
    except OSError as error:
        if error.errno == errno.ECONNREFUSED:
            result.update(state="refused", reason="tcp_connection_refused")
    finally:
        connection.close()
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return result


def host_key_fingerprint(output):
    if len(output) > KEYSCAN_OUTPUT_LIMIT:
        raise ValueError("keyscan_output_limit_exceeded")
    lines = output.decode("ascii").splitlines()
    if len(lines) != 1:
        raise ValueError("unexpected_keyscan_output")
    fields = lines[0].split()
    if len(fields) != 3 or fields[:2] != [HOST, "ssh-ed25519"]:
        raise ValueError("unexpected_keyscan_output")
    key = base64.b64decode(fields[2], validate=True)
    if len(key) != 51 or key[:19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20":
        raise ValueError("invalid_ed25519_host_key")
    return "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode("ascii").rstrip("=")


def host_key_observation(deadline):
    started = time.monotonic()
    result = {
        "port": 22,
        "state": "error",
        "reason": "keyscan_failed",
        "expected_fingerprint": HOST_KEY_PIN,
        "observed_fingerprint": None,
    }
    remaining = deadline - started
    if remaining <= 0:
        return {**result, "state": "not_run", "reason": "probe_deadline_exceeded", "elapsed_ms": 0}
    try:
        process = subprocess.run(
            [KEYSCAN, "-4", "-T", "5", "-t", "ed25519", "-p", "22", HOST],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=min(6, remaining),
            check=False,
        )
        if process.returncode == 0:
            fingerprint = host_key_fingerprint(process.stdout)
            result["observed_fingerprint"] = fingerprint
            matched = fingerprint == HOST_KEY_PIN
            result.update(
                state="matched" if matched else "mismatched",
                reason="pinned_ed25519_host_key" if matched else "host_key_pin_mismatch",
            )
    except subprocess.TimeoutExpired:
        # subprocess.run kills and reaps the scan before raising its timeout.
        result.update(state="timeout", reason="keyscan_timeout")
    except (OSError, ValueError, UnicodeError):
        pass
    finally:
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return result


def probe(environment=None):
    started_wall, started = time.time(), time.monotonic()
    report = {
        "format": 1,
        "origin": HOST,
        "nonce": None,
        "source_commit": None,
        "run_id": None,
        "run_attempt": None,
        "workflow": WORKFLOW_NAME,
        "runner_environment": None,
        "started_at": utc(started_wall),
        "state": "failed",
        "reason": "probe_not_completed",
        "public_admin_port_closed": False,
        "observations": {},
    }
    try:
        report.update(runtime_identity(os.environ if environment is None else environment))
        deadline = started + PROBE_SECONDS
        control = tcp_observation(22, deadline)
        pin = host_key_observation(deadline)
        target = tcp_observation(2222, deadline)
        report["observations"] = {
            "public_ssh_control": control,
            "public_ssh_host_key": pin,
            "public_admin_port": target,
        }
        passed = (
            control["state"] == "open"
            and pin["state"] == "matched"
            and target["state"] in ("refused", "timeout")
            and time.monotonic() <= deadline
        )
        report.update(
            state="passed" if passed else "failed",
            reason="pinned_control_and_closed_public_admin_port"
            if passed
            else "boundary_not_proven",
            public_admin_port_closed=passed,
        )
    except ValueError:
        report["reason"] = "invalid_runner_identity_or_nonce"
    except Exception:
        report["reason"] = "probe_internal_error"
    report["observed_at"] = time.time()
    report["finished_at"] = utc(report["observed_at"])
    report["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return report


def main():
    report = probe()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if os.environ.get("GITHUB_OUTPUT"):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write("nonce=" + (report["nonce"] or "invalid") + "\n")
    print("DEV management boundary observation: " + report["state"])
    return 0 if report["state"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
