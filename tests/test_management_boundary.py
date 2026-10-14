import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "management_boundary_probe", ROOT / "deploy/probe_management_boundary.py"
)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
KEY = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
KEYSCAN_OUTPUT = probe.HOST.encode() + b" ssh-ed25519 " + base64.b64encode(KEY) + b"\n"
FINGERPRINT = "SHA256:" + base64.b64encode(hashlib.sha256(KEY).digest()).decode().rstrip("=")


@pytest.fixture
def hosted_environment(monkeypatch):
    monkeypatch.setattr(probe, "PLATFORM", "linux")
    return {
        "SUDO_MANAGEMENT_NONCE": "c" * 32,
        "GITHUB_SHA": "a" * 40,
        "GITHUB_RUN_ID": "1234",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
        "GITHUB_REPOSITORY": "KevinTan2025/Sunway-Sudo",
        "GITHUB_WORKFLOW": probe.WORKFLOW_NAME,
    }


def install_sockets(monkeypatch, states):
    connections = []

    class Connection:
        def __init__(self, family, kind):
            assert (family, kind) == (socket.AF_INET, socket.SOCK_STREAM)
            self.closed = False
            self.destination = None
            connections.append(self)

        def settimeout(self, timeout):
            assert 0 < timeout <= 6
            self.timeout = timeout

        def connect(self, destination):
            self.destination = destination
            assert destination[0] == "45.77.174.139"
            result = states[destination[1]]
            if isinstance(result, Exception):
                raise result

        def recv(self, *_):
            raise AssertionError("A banner cannot establish whether a TCP port is closed")

        def close(self):
            self.closed = True

    monkeypatch.setattr(probe.socket, "socket", Connection)
    return connections


def install_keyscan(monkeypatch, output=KEYSCAN_OUTPUT, returncode=0):
    def run(arguments, **options):
        assert arguments == [
            "/usr/bin/ssh-keyscan",
            "-4",
            "-T",
            "5",
            "-t",
            "ed25519",
            "-p",
            "22",
            "45.77.174.139",
        ]
        assert options["stdin"] == subprocess.DEVNULL
        assert options["stderr"] == subprocess.DEVNULL
        assert options["stdout"] == subprocess.PIPE
        assert options["check"] is False
        assert 0 < options["timeout"] <= 6
        assert "shell" not in options
        return subprocess.CompletedProcess(arguments, returncode, output)

    monkeypatch.setattr(probe.subprocess, "run", run)


@pytest.mark.parametrize("target", [ConnectionRefusedError(), TimeoutError()])
def test_only_refusal_or_timeout_with_pinned_control_proves_closed(
    monkeypatch, hosted_environment, target
):
    assert probe.HOST_KEY_PIN == "SHA256:0dquf6aMrL//N7WzH03C7iVFOpDGZiJQKB/mnlcf4jM"
    monkeypatch.setattr(probe, "HOST_KEY_PIN", FINGERPRINT)
    connections = install_sockets(monkeypatch, {22: None, 2222: target})
    install_keyscan(monkeypatch)
    report = probe.probe(hosted_environment)
    assert report["state"] == "passed" and report["public_admin_port_closed"] is True
    assert report["nonce"] == "c" * 32 and report["source_commit"] == "a" * 40
    assert (report["run_id"], report["run_attempt"]) == ("1234", "1")
    assert all(connection.closed for connection in connections)
    assert report["observations"]["public_ssh_host_key"]["observed_fingerprint"] == FINGERPRINT
    assert report["elapsed_ms"] <= probe.PROBE_SECONDS * 1000


@pytest.mark.parametrize("target", [None, OSError("unreachable fixture-secret")])
def test_open_or_unreachable_target_cannot_pass(monkeypatch, hosted_environment, target):
    monkeypatch.setattr(probe, "HOST_KEY_PIN", FINGERPRINT)
    install_sockets(monkeypatch, {22: None, 2222: target})
    install_keyscan(monkeypatch)
    report = probe.probe(hosted_environment)
    assert report["state"] == "failed" and report["public_admin_port_closed"] is False
    assert "fixture-secret" not in json.dumps(report)


@pytest.mark.parametrize("control", [ConnectionRefusedError(), TimeoutError(), OSError()])
def test_target_timeout_without_reachable_control_cannot_pass(
    monkeypatch, hosted_environment, control
):
    monkeypatch.setattr(probe, "HOST_KEY_PIN", FINGERPRINT)
    install_sockets(monkeypatch, {22: control, 2222: TimeoutError()})
    install_keyscan(monkeypatch)
    assert probe.probe(hosted_environment)["state"] == "failed"


def test_changed_host_key_fails_without_retaining_raw_key(monkeypatch, hosted_environment):
    install_sockets(monkeypatch, {22: None, 2222: ConnectionRefusedError()})
    install_keyscan(monkeypatch)
    report = probe.probe(hosted_environment)
    assert report["state"] == "failed" and report["public_admin_port_closed"] is False
    assert report["observations"]["public_ssh_host_key"]["state"] == "mismatched"
    assert base64.b64encode(KEY).decode() not in json.dumps(report)


def test_failed_scan_cannot_pass_even_with_matching_output(monkeypatch, hosted_environment):
    monkeypatch.setattr(probe, "HOST_KEY_PIN", FINGERPRINT)
    install_sockets(monkeypatch, {22: None, 2222: ConnectionRefusedError()})
    install_keyscan(monkeypatch, returncode=1)
    report = probe.probe(hosted_environment)
    assert report["state"] == "failed"
    assert report["observations"]["public_ssh_host_key"]["observed_fingerprint"] is None


@pytest.mark.parametrize(
    "output",
    [
        b"",
        b"x" * 1025,
        KEYSCAN_OUTPUT * 2,
        KEYSCAN_OUTPUT.replace(b"ssh-ed25519", b"ssh-rsa"),
        KEYSCAN_OUTPUT.replace(b"45.77.174.139", b"89.23.82.43"),
        b"\xff",
        b"45.77.174.139 ssh-ed25519 !\n",
    ],
)
def test_keyscan_output_must_be_bounded_single_fixed_host_ed25519_key(output):
    with pytest.raises((ValueError, UnicodeError)):
        probe.host_key_fingerprint(output)


@pytest.mark.parametrize(
    "variable,value",
    [
        ("SUDO_MANAGEMENT_NONCE", "c" * 31),
        ("SUDO_MANAGEMENT_NONCE", "c" * 32 + "\n"),
        ("SUDO_MANAGEMENT_NONCE", "$(touch /tmp/invalid)"),
        ("GITHUB_SHA", "invalid"),
        ("GITHUB_RUN_ID", "123\nsecret"),
        ("GITHUB_RUN_ATTEMPT", "0"),
        ("RUNNER_ENVIRONMENT", "self-hosted"),
        ("GITHUB_REPOSITORY", "other/repo"),
    ],
)
def test_invalid_identity_stops_before_network_and_discards_input(
    monkeypatch, hosted_environment, variable, value
):
    hosted_environment[variable] = value
    monkeypatch.setattr(probe, "tcp_observation", lambda *_: pytest.fail("unexpected network"))
    report = probe.probe(hosted_environment)
    assert report["state"] == "failed" and report["observations"] == {}
    assert report["nonce"] is None and report["source_commit"] is None
    assert all(
        report[field] is None for field in ("nonce", "source_commit", "run_id", "run_attempt")
    )
    if any(character in value for character in ("\n", "$")):
        assert value not in json.dumps(report)


def test_other_ports_and_expired_deadline_never_create_socket(monkeypatch):
    monkeypatch.setattr(probe.socket, "socket", lambda *_: pytest.fail("unexpected socket"))
    with pytest.raises(ValueError):
        probe.tcp_observation(443, time.monotonic() + 1)
    assert probe.tcp_observation(2222, time.monotonic() - 1)["state"] == "not_run"
    assert probe.host_key_observation(time.monotonic() - 1)["state"] == "not_run"


def test_tcp_connect_uses_remaining_shared_budget_and_closes_on_error(monkeypatch):
    monkeypatch.setattr(probe.time, "monotonic", lambda: 100)
    connections = install_sockets(monkeypatch, {2222: OSError()})
    assert probe.tcp_observation(2222, 101)["state"] == "error"
    assert connections[0].timeout == 1 and connections[0].closed


def test_shared_probe_budget_rejects_observations_that_finish_late(monkeypatch, hosted_environment):
    clock, deadlines = [100], []
    monkeypatch.setattr(probe.time, "monotonic", lambda: clock[0])

    def tcp(port, deadline):
        deadlines.append(deadline)
        clock[0] += 4 if port == 22 else 9
        return {"port": port, "state": "open" if port == 22 else "refused"}

    def scan(deadline):
        deadlines.append(deadline)
        clock[0] += 6
        return {"port": 22, "state": "matched"}

    monkeypatch.setattr(probe, "tcp_observation", tcp)
    monkeypatch.setattr(probe, "host_key_observation", scan)
    report = probe.probe(hosted_environment)
    assert 0 < probe.PROBE_SECONDS <= 20
    assert deadlines == [100 + probe.PROBE_SECONDS] * 3
    assert report["state"] == "failed" and report["public_admin_port_closed"] is False


def test_keyscan_timeout_kills_and_reaps_child_without_logging_output(monkeypatch):
    original_run, original_popen = subprocess.run, subprocess.Popen
    children = []

    def popen(*arguments, **options):
        child = original_popen(*arguments, **options)
        children.append(child)
        return child

    def run(_arguments, **options):
        options["timeout"] = 0.1
        return original_run(
            [
                sys.executable,
                "-c",
                "import time; print('fixture-secret', flush=True); time.sleep(30)",
            ],
            **options,
        )

    monkeypatch.setattr(probe.subprocess, "Popen", popen)
    monkeypatch.setattr(probe.subprocess, "run", run)
    started = time.monotonic()
    report = probe.host_key_observation(started + 1)
    assert time.monotonic() - started < 2
    assert report["state"] == "timeout"
    assert children and all(child.poll() is not None for child in children)
    assert "fixture-secret" not in json.dumps(report)


def test_main_writes_one_small_json_and_safe_nonce_output(
    monkeypatch, hosted_environment, tmp_path
):
    monkeypatch.setattr(probe, "HOST_KEY_PIN", FINGERPRINT)
    install_sockets(monkeypatch, {22: None, 2222: ConnectionRefusedError()})
    install_keyscan(monkeypatch)
    for key, value in hosted_environment.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(probe, "OUTPUT", tmp_path / "artifact/boundary.json")
    output = tmp_path / "step-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    assert probe.main() == 0
    assert list((tmp_path / "artifact").iterdir()) == [probe.OUTPUT]
    assert probe.OUTPUT.stat().st_size < 4096
    assert json.loads(probe.OUTPUT.read_text())["state"] == "passed"
    assert output.read_text() == "nonce=" + "c" * 32 + "\n"
