import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

import pytest

from sudo_mirror import benchmarks

SPEC = importlib.util.spec_from_file_location(
    "benchmark_run", Path(__file__).parents[1] / "scripts/benchmark_run.py"
)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)

BODY = os.urandom(200_000)
SHA = hashlib.sha256(BODY).hexdigest()
COMMIT = "b" * 40
OBJECT = "/debian/pool/main/h/hello/hello_2.10-3_amd64.deb"


class Mirror(BaseHTTPRequestHandler):
    routes = {}
    seen = []

    def do_GET(self):
        Mirror.seen.append(self.path)
        status, body, headers = Mirror.routes.get(self.path, (404, b"", {}))
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@pytest.fixture
def mirror():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Mirror)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    Mirror.routes, Mirror.seen = {OBJECT: (200, BODY, {})}, []
    port = server.server_address[1]

    def connect(host, address, _port, *, timeout):
        # Plain HTTP stands in for TLS; the runner still asks for the named host's object.
        assert (host, address) == ("mirror.example", "127.0.0.1")
        return http.client.HTTPConnection(address, port, timeout=timeout)

    yield {"connect": connect, "lookup": lambda host, family, port: "127.0.0.1"}
    server.shutdown()
    server.server_close()


def http_args(tmp_path, condition="warm", **changes):
    values = {
        "--condition": condition,
        "--url": f"https://mirror.example{OBJECT}",
        "--bytes": str(len(BODY)),
        "--sha256": SHA,
        "--client": "lab-1",
        "--family": "ipv4",
        "--commit": COMMIT,
        "--out-dir": str(tmp_path / "runs"),
        **changes,
    }
    arguments = ["http"]
    for key, value in values.items():
        if value is not None:
            arguments += [key, value]
    return arguments


def recorded(tmp_path):
    files = sorted((tmp_path / "runs").iterdir())
    assert [path.name for path in files if path.name.startswith(".")] == []
    return [json.loads(path.read_text()) for path in files], files


def test_successful_download_is_timed_verified_and_readable_by_the_api(tmp_path, mirror, capsys):
    assert runner.main(http_args(tmp_path), **mirror) == 0
    (run,), (path,) = recorded(tmp_path)
    parsed = benchmarks.parse_run(run)
    assert parsed["status"] == "ok" and parsed["bytes"] == len(BODY)
    assert 0 < run["ttfb_seconds"] <= run["total_seconds"]
    expected = len(BODY) * 8 / run["total_seconds"]
    assert abs(run["throughput_bits_per_second"] - expected) / expected < 0.01
    assert run["object"] == {"path": OBJECT, "bytes": len(BODY), "sha256": SHA}
    assert benchmarks.NAME.fullmatch(path.name)
    if sys.platform != "win32":
        assert path.stat().st_mode & 0o777 == 0o644
    assert len(benchmarks.load(tmp_path / "runs", 0)["runs"]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "ok"


@pytest.mark.parametrize(
    "route,reason",
    [
        ((200, b"x" * len(BODY), {}), "checksum_mismatch"),
        ((200, BODY[:-1], {}), "size_mismatch"),
        ((200, BODY + b"x", {}), "size_exceeded"),
        ((404, b"", {}), "http_404"),
        ((301, b"", {"Location": "https://elsewhere.example/x.deb"}), "http_301"),
    ],
)
def test_failed_downloads_are_still_recorded(tmp_path, mirror, capsys, route, reason):
    Mirror.routes[OBJECT] = route
    assert runner.main(http_args(tmp_path), **mirror) == 1
    (run,), _ = recorded(tmp_path)
    assert benchmarks.parse_run(run)["status"] == "failed"
    assert run["throughput_bits_per_second"] is None and run["ttfb_seconds"] is not None
    assert json.loads(capsys.readouterr().out)["reason"] == reason
    assert Mirror.seen == [OBJECT]


def test_time_budget_and_interruption_are_recorded(tmp_path, mirror):
    ticks = iter(range(0, 10**6, 400))
    assert runner.main(http_args(tmp_path, "cold"), clock=lambda: next(ticks), **mirror) == 1
    (run,), _ = recorded(tmp_path)
    assert run["status"] == "failed" and run["total_seconds"] >= 600

    class Interrupted(http.client.HTTPConnection):
        def getresponse(self):
            response = super().getresponse()

            def stop(*_):
                raise KeyboardInterrupt

            response.read1 = stop
            return response

    def connect(host, address, port, *, timeout):
        connection = mirror["connect"](host, address, port, timeout=timeout)
        return Interrupted(connection.host, connection.port, timeout=timeout)

    out = tmp_path / "interrupted"
    arguments = http_args(tmp_path, **{"--out-dir": str(out)})
    assert runner.main(arguments, connect=connect, lookup=mirror["lookup"]) == 130
    (path,) = out.iterdir()
    run = json.loads(path.read_text())
    assert benchmarks.parse_run(run)["status"] == "interrupted"


def test_direct_runs_need_no_commit_but_cache_runs_do(tmp_path, mirror):
    assert runner.main(http_args(tmp_path, "direct", **{"--commit": None}), **mirror) == 0
    (run,), _ = recorded(tmp_path)
    assert run["commit"] is None and benchmarks.parse_run(run)["condition"] == "direct"
    with pytest.raises(SystemExit) as error:
        runner.main(http_args(tmp_path, "cold", **{"--commit": None}), **mirror)
    assert error.value.code == 2


@pytest.mark.parametrize(
    "change",
    [
        {"--client": "Lab 1"},
        {"--commit": "abc"},
        {"--url": f"http://mirror.example{OBJECT}"},
        {"--url": f"https://mirror.example{OBJECT}?fresh=1"},
        {"--url": "https://mirror.example/debian/../etc/passwd"},
        {"--sha256": "X" * 64},
        {"--bytes": "0"},
        {"--timeout": "0"},
    ],
)
def test_invalid_arguments_record_nothing(tmp_path, mirror, change):
    with pytest.raises(SystemExit) as error:
        runner.main(http_args(tmp_path, **change), **mirror)
    assert error.value.code == 2
    assert not (tmp_path / "runs").exists()
    assert Mirror.seen == []


def iperf_args(tmp_path, family="ipv6"):
    return [
        "iperf3",
        "--server",
        "far.example",
        "--client",
        "lab-1",
        "--family",
        family,
        "--commit",
        COMMIT,
        "--out-dir",
        str(tmp_path / "runs"),
    ]


def test_iperf3_baseline_uses_reverse_mode_and_records_the_receiver_view(tmp_path):
    calls = []
    report = {
        "end": {
            "sum_received": {"seconds": 10.01, "bytes": 1_175_000_000, "bits_per_second": 939e6}
        }
    }

    def execute(command, **options):
        calls.append((command, options))
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(report))

    assert runner.main(iperf_args(tmp_path), execute=execute) == 0
    command, options = calls[0]
    assert {"--json", "--reverse", "-6"} <= set(command) and options["timeout"] == 40
    (run,), _ = recorded(tmp_path)
    parsed = benchmarks.parse_run(run)
    assert (parsed["kind"], parsed["condition"], parsed["object"]) == ("iperf3", "baseline", None)
    assert run["throughput_bits_per_second"] == 939e6


@pytest.mark.parametrize(
    "outcome",
    [
        subprocess.CompletedProcess([], 1, stdout=json.dumps({"error": "unable to connect"})),
        subprocess.CompletedProcess([], 0, stdout="not json"),
        subprocess.CompletedProcess([], 0, stdout=json.dumps({"end": {}})),
    ],
)
def test_iperf3_errors_are_recorded_as_failed_runs(tmp_path, outcome):
    assert runner.main(iperf_args(tmp_path, "ipv4"), execute=lambda *_, **__: outcome) == 1
    (run,), _ = recorded(tmp_path)
    assert benchmarks.parse_run(run)["status"] == "failed"


def test_missing_iperf3_records_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda name: None)
    with pytest.raises(SystemExit) as error:
        runner.main(iperf_args(tmp_path))
    assert error.value.code == 2 and not (tmp_path / "runs").exists()


def test_runs_in_the_same_second_get_distinct_names(tmp_path):
    run = runner.run_document("http", "warm", "lab-1", "ipv4", "2026-11-02T03:00:00Z", COMMIT, None)
    first = runner.write_run(run, tmp_path)
    second = runner.write_run(run, tmp_path)
    assert first.name == "20261102T030000Z-http-warm-ipv4-lab-1.json"
    assert second.name == "20261102T030000Z-http-warm-ipv4-lab-1-2.json"
    assert all(benchmarks.NAME.fullmatch(path.name) for path in (first, second))
