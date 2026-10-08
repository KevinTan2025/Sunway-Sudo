"""Activation failures remain fatal and export only bounded, private diagnostics."""

from contextlib import contextmanager
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace
import urllib.error

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_recovery as runner
import ci_recovery_platform as platform


@pytest.fixture
def bash():
    executable = shutil.which("bash")
    if not executable and Path("C:/Program Files/Git/bin/bash.exe").exists():
        executable = "C:/Program Files/Git/bin/bash.exe"
    if not executable:
        pytest.skip("Bash is needed to exercise the actual bootstrap EXIT trap")
    return executable


@pytest.mark.parametrize("mode, code", [("--activate", 0), ("--apply", 7), ("--configure", 1)])
def test_actual_trap_is_silent_for_success_and_other_modes(bash, mode, code):
    source = (ROOT / "deploy/observability-bootstrap.sh").read_text()
    prefix = source.split("mode=${1:-}; shift || true\n", 1)[0]
    assert prefix != source
    result = subprocess.run(
        [bash, "-c", prefix + f"\nmode={mode}\nexit {code}\n"],
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == code
    assert result.stdout == result.stderr == b""


@pytest.mark.parametrize("failure, code", [("die private-secret", 1), ("false", 1), ("exit 7", 7)])
def test_actual_exit_trap_survives_capture_and_guest_sanitization(
    bash, failure, code, tmp_path, monkeypatch, capsys
):
    # Execute the actual source trap, including die()'s explicit exit, without
    # running privileged bootstrap operations on the test host.
    source = (ROOT / "deploy/observability-bootstrap.sh").read_text()
    prefix = source.split("mode=${1:-}; shift || true\n", 1)[0]
    assert prefix != source
    deployment = tmp_path / "deploy"
    deployment.mkdir()
    (deployment / "observability-bootstrap.sh").write_text(
        prefix
        + "\nmode=--activate\nactivation_phase=http_readiness\nactivation_attempt=45\n"
        + "printf 'private-secret\\n'\n"
        + failure
        + "\n"
    )
    real_run = subprocess.run
    calls = []

    def controlled_run(arguments, **kwargs):
        calls.append(arguments)
        assert kwargs["capture_output"] is True
        if arguments[0] == "bash":
            assert kwargs["timeout"] == 1800
            return real_run(
                [bash, str(Path(arguments[1])).replace("\\", "/"), *arguments[2:]], **kwargs
            )
        assert arguments[:2] == ["systemctl", "show"]
        assert arguments[2] in platform.MONITORING
        assert kwargs["timeout"] == 3
        return SimpleNamespace(
            returncode=0,
            stdout="ActiveState=failed\nResult=exit-code\nExecMainStatus=1\nEnvironment=private-secret\n",
        )

    @contextmanager
    def response(url, **kwargs):
        assert kwargs["timeout"] == 2
        yield SimpleNamespace(status=503)

    monkeypatch.setattr(platform, "SOURCE", tmp_path)
    monkeypatch.setattr(platform.subprocess, "run", controlled_run)
    monkeypatch.setattr(platform, "request", response)
    monkeypatch.setattr(platform.recovery, "verify_host", lambda *args: None)
    monkeypatch.setattr(
        platform,
        "restore_monitoring",
        lambda commit: platform.profile_script("observability-bootstrap.sh", "--activate", commit),
    )
    monkeypatch.setattr(
        sys, "argv", ["ci_recovery_platform.py", "monitoring", "--commit", "a" * 40]
    )
    assert platform.main() == 1
    output = capsys.readouterr()
    report = json.loads(output.out)
    assert report["reason"] == "platform_observability_activate_failed"
    assert report["error_type"] == "MonitoringActivationFailure"
    diagnostic = runner.safe_guest_diagnostic(output.out.encode(), output.err.encode())
    assert diagnostic["guest_bootstrap"] == {
        "outcome": "nonzero_exit",
        "snapshot_after_failure": True,
        "http_status_only": True,
        "phase": "http_readiness",
        "attempt": 45,
        "exit_code": code,
    }
    assert all(
        value == {"http_status": 503} for value in diagnostic["guest_readiness"]["last"].values()
    )
    assert len(calls) == 4  # One bootstrap and three read-only unit observations.
    assert "private-secret" not in output.out + output.err + json.dumps(diagnostic)


@pytest.mark.parametrize(
    "marker",
    [
        b"SUDO_OBSERVABILITY_DIAGNOSTIC phase=private_secret attempt=1 exit=1\n",
        b"SUDO_OBSERVABILITY_DIAGNOSTIC phase=http_readiness attempt=46 exit=1\n",
        b"SUDO_OBSERVABILITY_DIAGNOSTIC phase=http_readiness attempt=1 exit=256\n",
        b"SUDO_OBSERVABILITY_DIAGNOSTIC phase=http_readiness attempt=1 exit=7\n",
        b"SUDO_OBSERVABILITY_DIAGNOSTIC phase=http_readiness attempt=1 exit=1 secret=private\n",
        b"SUDO_OBSERVABILITY_DIAGNOSTIC phase=http_readiness attempt=1 exit=1\n" + b"x" * 4096,
    ],
)
def test_unknown_malformed_mismatched_or_unbounded_markers_do_not_claim_a_phase(
    monkeypatch, marker
):
    monkeypatch.setattr(platform, "monitoring_failure_snapshot", lambda: {})
    error = platform.MonitoringActivationFailure(marker, exit_code=1)
    assert "phase" not in error.bootstrap
    assert "attempt" not in error.bootstrap
    assert "private" not in json.dumps(error.bootstrap)


def test_snapshot_failure_does_not_replace_the_original_activation_failure(monkeypatch):
    def failed_snapshot():
        raise RuntimeError("private-secret")

    def failed_activation(arguments, **kwargs):
        raise subprocess.TimeoutExpired(arguments, kwargs["timeout"], stderr=b"private-secret")

    monkeypatch.setattr(platform, "monitoring_failure_snapshot", failed_snapshot)
    monkeypatch.setattr(platform.subprocess, "run", failed_activation)
    with pytest.raises(platform.MonitoringActivationFailure) as caught:
        platform.profile_script("observability-bootstrap.sh", "--activate", "a" * 40)
    assert str(caught.value) == "platform_observability_activate_failed"
    assert caught.value.bootstrap["outcome"] == "timeout"
    assert "phase" not in caught.value.bootstrap
    assert all(
        value == {"reason": "diagnostic_unavailable"}
        for value in caught.value.readiness["last"].values()
    )
    assert "private-secret" not in json.dumps(caught.value.__dict__)


def test_success_and_other_bootstraps_do_not_collect_failure_diagnostics(monkeypatch):
    calls = []

    def run(arguments, **kwargs):
        calls.append(arguments)
        return SimpleNamespace(returncode=0, stdout=b"private-secret", stderr=b"")

    def forbidden_snapshot():
        raise AssertionError("No diagnostic probes on successful or unrelated commands")

    monkeypatch.setattr(platform.subprocess, "run", run)
    monkeypatch.setattr(platform, "monitoring_failure_snapshot", forbidden_snapshot)
    for name, mode in (
        ("observability-bootstrap.sh", "--activate"),
        ("observability-bootstrap.sh", "--configure"),
        ("apt-bootstrap.sh", "--activate"),
    ):
        assert platform.profile_script(name, mode, "a" * 40) is None
    assert len(calls) == 3


def test_snapshot_is_bounded_read_only_status_without_response_bodies(monkeypatch):
    units = []
    urls = []
    closed = []

    def status(arguments, **kwargs):
        units.append(arguments)
        assert arguments[:2] == ["systemctl", "show"]
        assert kwargs == {"capture_output": True, "text": True, "timeout": 3}
        if arguments[2] == "prometheus.service":
            return SimpleNamespace(
                returncode=0,
                stdout="ActiveState=active\nSubState=private-secret\nResult=success\nExecMainStatus=999\nPassword=private-secret\n",
            )
        if arguments[2] == "prometheus-node-exporter.service":
            raise subprocess.TimeoutExpired(arguments, 3, stderr=b"private-secret")
        raise OSError("private-secret")

    class StatusOnly:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_):
            closed.append(True)

        def read(self, *_):
            raise AssertionError("Diagnostic snapshot must not read response bodies")

    def request(url, **kwargs):
        urls.append((url, kwargs))
        if ":9090/" in url:
            return StatusOnly()
        if ":9100/" in url:
            raise urllib.error.HTTPError(
                url, 503, "private-secret", {}, io.BytesIO(b"private-secret")
            )
        raise platform.TransportFailure(
            url, SimpleNamespace(reason=ConnectionRefusedError(111, "private-secret"))
        )

    monkeypatch.setattr(platform.subprocess, "run", status)
    monkeypatch.setattr(platform, "request", request)
    snapshot = platform.monitoring_failure_snapshot()
    assert units == [
        [
            "systemctl",
            "show",
            unit,
            "--property=ActiveState,SubState,Result,ExecMainStatus,NRestarts,"
            "ExecMainStartTimestampMonotonic,MemoryCurrent,MemoryPeak,ControlGroup",
        ]
        for unit in platform.MONITORING
    ]
    assert urls == [
        (url, {"monitoring": grafana, "timeout": 2})
        for _, url, grafana in platform.MONITORING_READY
    ]
    assert closed == [True]
    assert snapshot["units"] == {
        "prometheus.service": {"query_result": "ok", "ActiveState": "active", "Result": "success"},
        "prometheus-node-exporter.service": {"query_result": "timeout"},
        "grafana-server.service": {"query_result": "unavailable"},
    }
    assert snapshot["last"] == {
        "prometheus": {"http_status": 200},
        "node-exporter": {"http_status": 503},
        "grafana": {"endpoint": "grafana", "error_type": "ConnectionRefusedError", "errno": 111},
    }
    assert "private-secret" not in json.dumps(snapshot)


def test_resident_readiness_counts_survive_guest_runner_boundary_without_shell_round_claim(
    monkeypatch,
):
    summary = {
        "result": "failed",
        "reason": "deadline_exhausted",
        "deadline_seconds": 180,
        "attempts": {"prometheus": 87, "node-exporter": 87, "grafana": 87},
        "last": {
            "prometheus": {"http_status": 200, "reason": "ready"},
            "node-exporter": {"http_status": 200, "reason": "ready"},
            "grafana": {"reason": "connection_refused", "errno": 111, "body": "private-secret"},
        },
        "ready": ["prometheus", "node-exporter"],
        "pending": ["grafana"],
        "stderr": "private-secret",
    }
    monkeypatch.setattr(platform, "monitoring_failure_snapshot", lambda: {})
    stdout = b"private-secret\nSUDO_OBSERVABILITY_READINESS " + json.dumps(summary).encode() + b"\n"
    stderr = b"SUDO_OBSERVABILITY_DIAGNOSTIC phase=http_readiness attempt=0 exit=1\n"
    error = platform.MonitoringActivationFailure(stderr, exit_code=1, stdout=stdout)
    assert error.bootstrap["attempt"] == 0
    assert error.bootstrap["readiness_method"] == "resident_deadline"
    assert error.activation_readiness["attempts"] == {name: 87 for name in summary["attempts"]}
    evidence = runner.safe_guest_diagnostic(
        json.dumps(
            {
                "result": "failed",
                "reason": str(error),
                "bootstrap": error.bootstrap,
                "activation_readiness": error.activation_readiness,
            }
        ).encode(),
        b"",
    )
    assert evidence["guest_activation_readiness"] == error.activation_readiness
    assert evidence["guest_bootstrap"]["readiness_method"] == "resident_deadline"
    assert "private-secret" not in json.dumps(evidence)
    for invalid in (stdout + stdout, b"SUDO_OBSERVABILITY_READINESS {bad}\n", stdout + b"x" * 8192):
        assert (
            platform.MonitoringActivationFailure(
                stderr, exit_code=1, stdout=invalid
            ).activation_readiness
            == {}
        )
