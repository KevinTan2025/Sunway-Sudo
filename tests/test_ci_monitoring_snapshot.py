"""Failure resource diagnostics are bounded observations, never recovery actions."""

from contextlib import contextmanager
import json
from pathlib import Path
import stat
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_recovery as runner
import ci_recovery_platform as platform


@pytest.fixture
def snapshot(monkeypatch):
    @contextmanager
    def request(*_, **__):
        yield SimpleNamespace(status=503)

    monkeypatch.setattr(platform, "request", request)
    monkeypatch.setattr(platform.time, "monotonic_ns", lambda: 400 * 86400 * 10**9)

    def observe(properties):
        def status(arguments, **kwargs):
            assert arguments[:2] == ["systemctl", "show"]
            assert arguments[2] in platform.MONITORING
            assert kwargs == {"capture_output": True, "text": True, "timeout": 3}
            raw = properties(arguments[2]) if callable(properties) else properties
            return SimpleNamespace(returncode=0, stdout=raw)

        monkeypatch.setattr(platform.subprocess, "run", status)
        return platform.monitoring_failure_snapshot()

    return observe


def cgroup_reader(monkeypatch, data, *, fail_at=None, regular=True):
    opened, closed, reads = [], [], []

    def open_file(path, flags, *, dir_fd=None):
        opened.append((path, flags, dir_fd))
        assert flags & 2  # O_NOFOLLOW on every path component and final file.
        if path == fail_at:
            raise OSError("private-secret")
        if path == "/":
            assert dir_fd is None
        else:
            assert dir_fd == len(opened) - 1
        if path == "memory.events":
            assert flags & 8 and not flags & 1  # Nonblocking regular file, not directory.
        else:
            assert flags & 1
        return len(opened)

    def read_file(descriptor, limit):
        assert limit == 4097
        reads.append(descriptor)
        if isinstance(data, Exception):
            raise data
        return data[:limit]

    monkeypatch.setattr(
        platform,
        "os",
        SimpleNamespace(
            O_RDONLY=0,
            O_DIRECTORY=1,
            O_NOFOLLOW=2,
            O_CLOEXEC=4,
            O_NONBLOCK=8,
            open=open_file,
            read=read_file,
            fstat=lambda _: SimpleNamespace(st_mode=stat.S_IFREG if regular else stat.S_IFIFO),
            close=closed.append,
        ),
    )
    return opened, closed, reads


def test_snapshot_and_runner_preserve_only_bounded_resource_fields(snapshot, monkeypatch):
    opened, closed, reads = cgroup_reader(monkeypatch, b"low 0\nhigh 1\noom 2\noom_kill 1\n")
    now_us = 400 * 86400 * 10**6

    def properties(unit):
        return (
            "ActiveState=activating\nNRestarts=4\nMemoryCurrent=1048576\nMemoryPeak=2097152\n"
            f"ExecMainStartTimestampMonotonic={now_us - 12345678}\n"
            f"ControlGroup=/system.slice/{unit}\nPassword=private-secret\n"
        )

    raw = snapshot(properties)
    expected = {
        "query_result": "ok",
        "ActiveState": "activating",
        "NRestarts": "4",
        "MemoryCurrent": 1048576,
        "MemoryPeak": 2097152,
        "ExecMainStartAgeSeconds": 12,
        "memory_events": {"oom": 2, "oom_kill": 1},
    }
    assert raw["units"] == {unit: expected for unit in platform.MONITORING}
    assert runner.safe_readiness_diagnostic(raw)["units"] == raw["units"]
    assert len(opened) == len(closed) == 21 and len(reads) == 3
    assert [path for path, _, _ in opened] == [
        component
        for unit in platform.MONITORING
        for component in ("/", "sys", "fs", "cgroup", "system.slice", unit, "memory.events")
    ]
    assert closed == [
        descriptor for start in (7, 14, 21) for descriptor in range(start, start - 7, -1)
    ]
    assert "private-secret" not in json.dumps(raw)
    assert "ControlGroup" not in json.dumps(raw)
    assert "ExecMainStartTimestampMonotonic" not in json.dumps(raw)


@pytest.mark.parametrize(
    "group",
    [
        "/private-secret",
        "/system.slice/../prometheus.service",
        "/system.slice/prometheus.service/child",
        "/system.slice/prometheus.service/",
        "/system.slice/prometheus.service\x00private-secret",
        "/system.slice/grafana-server.service",
        "system.slice/prometheus.service",
        "",
    ],
)
def test_foreign_cgroup_paths_are_never_opened(snapshot, monkeypatch, group):
    opened, _, _ = cgroup_reader(monkeypatch, b"oom 1\noom_kill 1\n")
    raw = snapshot(lambda unit: f"ControlGroup={group}\n" if unit == "prometheus.service" else "")
    assert not opened
    assert all(fields == {"query_result": "ok"} for fields in raw["units"].values())


@pytest.mark.parametrize(
    "component", ["/", "sys", "fs", "cgroup", "system.slice", "prometheus.service", "memory.events"]
)
def test_symlink_or_open_errors_are_not_followed_or_exported(snapshot, monkeypatch, component):
    opened, closed, reads = cgroup_reader(monkeypatch, b"oom 0\noom_kill 0\n", fail_at=component)
    raw = snapshot(
        lambda unit: (
            "ControlGroup=/system.slice/prometheus.service\n"
            if unit == "prometheus.service"
            else ""
        )
    )
    assert len(closed) == len(opened) - 1 and not reads
    assert raw["units"]["prometheus.service"] == {"query_result": "ok"}
    assert "private-secret" not in json.dumps(raw)


@pytest.mark.parametrize(
    "data",
    [
        b"oom 1000001\noom_kill 1\n",
        b"oom -1\noom_kill 1\n",
        b"oom 1\noom_kill private-secret\n",
        b"oom 1\noom_kill 1\noom 2\n",
        b"oom 1\n",
        b"oom 1 private-secret\noom_kill 1\n",
        b"x" * 4097,
        OSError("private-secret"),
    ],
)
def test_invalid_or_unavailable_cgroup_counts_are_omitted(snapshot, monkeypatch, data):
    opened, closed, _ = cgroup_reader(monkeypatch, data)
    raw = snapshot(lambda unit: f"ControlGroup=/system.slice/{unit}\nMemoryCurrent=1\n")
    assert len(opened) == len(closed) == 21
    assert all(
        fields == {"query_result": "ok", "MemoryCurrent": 1} for fields in raw["units"].values()
    )
    assert "private-secret" not in json.dumps(raw)


def test_nonregular_cgroup_file_is_never_read(snapshot, monkeypatch):
    opened, closed, reads = cgroup_reader(monkeypatch, b"private-secret", regular=False)
    raw = snapshot(lambda unit: f"ControlGroup=/system.slice/{unit}\n")
    assert len(opened) == len(closed) == 21 and not reads
    assert all(fields == {"query_result": "ok"} for fields in raw["units"].values())


@pytest.mark.parametrize(
    "properties",
    [
        "NRestarts=1000001\n",
        "NRestarts=-1\n",
        "NRestarts=private-secret\n",
        "MemoryCurrent=68719476737\n",
        "MemoryPeak=18446744073709551615\n",
        "MemoryPeak=[not set]\n",
        "MemoryCurrent=-1\n",
        "MemoryCurrent=1\nMemoryCurrent=private-secret\n",
        "ExecMainStartTimestampMonotonic=0\n",
        f"ExecMainStartTimestampMonotonic={400 * 86400 * 10**6 + 1}\n",
        "ExecMainStartTimestampMonotonic=1\n",
        "ExecMainStartTimestampMonotonic=private-secret\n",
        "ExecMainStartTimestampMonotonic=100000000000000000000\n",
        "x" * (4096 - len("MemoryCurrent=1") - 1) + "\nMemoryCurrent=1private-secret",
    ],
)
def test_invalid_or_truncated_systemd_resource_properties_are_omitted(snapshot, properties):
    raw = snapshot(properties)
    assert all(fields == {"query_result": "ok"} for fields in raw["units"].values())


@pytest.mark.parametrize(
    "field, invalid",
    [
        ("NRestarts", True),
        ("NRestarts", "1000001"),
        ("MemoryCurrent", True),
        ("MemoryCurrent", -1),
        ("MemoryCurrent", "1"),
        ("MemoryPeak", 64 * 1024**3 + 1),
        ("ExecMainStartAgeSeconds", 365 * 86400 + 1),
        ("ExecMainStartAgeSeconds", float("inf")),
        ("memory_events", {"oom": True, "oom_kill": 0}),
        ("memory_events", {"oom": 0, "oom_kill": 1000001}),
        ("memory_events", {"oom": 0, "oom_kill": "private-secret"}),
        ("memory_events", {"oom": 0}),
    ],
)
def test_runner_rejects_invalid_resource_types_and_bounds(field, invalid):
    raw = {"units": {"prometheus.service": {field: invalid, "ControlGroup": "/private-secret"}}}
    assert runner.safe_readiness_diagnostic(raw)["units"] == {"prometheus.service": {}}


def test_runner_resource_upper_bounds_and_nested_allowlist():
    allowed = {
        "NRestarts": "1000000",
        "MemoryCurrent": 0,
        "MemoryPeak": 64 * 1024**3,
        "ExecMainStartAgeSeconds": 365 * 86400,
        "memory_events": {"oom": 1000000, "oom_kill": 0},
    }
    raw = {
        "units": {
            "private-secret.service": allowed,
            "prometheus.service": {
                **allowed,
                "memory_events": {**allowed["memory_events"], "private-secret": 1},
                "Password": "private-secret",
                "ExecMainStartTimestampMonotonic": "private-secret",
            },
        }
    }
    assert runner.safe_readiness_diagnostic(raw)["units"] == {"prometheus.service": allowed}


def test_snapshot_resource_limits_are_inclusive(snapshot, monkeypatch):
    cgroup_reader(monkeypatch, b"oom 1000000\noom_kill 0\n")
    raw = snapshot(
        lambda unit: (
            "NRestarts=1000000\nMemoryCurrent=0\nMemoryPeak=68719476736\n"
            f"ExecMainStartTimestampMonotonic={35 * 86400 * 10**6}\n"
            f"ControlGroup=/system.slice/{unit}\n"
        )
    )
    expected = {
        "query_result": "ok",
        "NRestarts": "1000000",
        "MemoryCurrent": 0,
        "MemoryPeak": 64 * 1024**3,
        "ExecMainStartAgeSeconds": 365 * 86400,
        "memory_events": {"oom": 1000000, "oom_kill": 0},
    }
    assert raw["units"] == {unit: expected for unit in platform.MONITORING}
