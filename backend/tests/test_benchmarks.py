import json
import os

from fastapi.testclient import TestClient
import pytest

from sudo_mirror import benchmarks
from sudo_mirror.api import create_app
from sudo_mirror.config import Settings


NOW = 1_790_000_000.0
SHA = "a" * 64


def run(**changes):
    document = {
        "schema": 1,
        "kind": "http",
        "condition": "warm",
        "client": "lab-1",
        "family": "ipv4",
        "started_at": "2026-11-02T03:00:00Z",
        "status": "ok",
        "commit": "b" * 40,
        "object": {"path": "/ubuntu/pool/main/h/hello/hello.deb", "bytes": 1000, "sha256": SHA},
        "ttfb_seconds": 0.02,
        "total_seconds": 0.5,
        "bytes": 1000,
        "throughput_bits_per_second": 16000.0,
    }
    document.update(changes)
    return document


def write(directory, name, document):
    directory.mkdir(exist_ok=True)
    (directory / name).write_text(json.dumps(document))


def test_runs_are_ordered_and_medians_use_only_successful_runs(tmp_path):
    folder = tmp_path / "benchmarks"
    write(folder, "c.json", run(started_at="2026-11-02T05:00:00Z", ttfb_seconds=0.04))
    write(folder, "a.json", run(ttfb_seconds=0.01))
    write(folder, "b.json", run(started_at="2026-11-02T04:00:00Z", ttfb_seconds=0.03))
    write(
        folder,
        "d.json",
        run(status="failed", ttfb_seconds=None, total_seconds=None, bytes=None),
    )
    write(
        folder,
        "e.json",
        run(
            kind="iperf3",
            condition="baseline",
            object=None,
            ttfb_seconds=None,
            bytes=125_000_000,
            total_seconds=10,
            throughput_bits_per_second=1e8,
        ),
    )
    write(
        folder,
        "f.json",
        run(condition="direct", commit=None, status="interrupted", throughput_bits_per_second=None),
    )
    body = benchmarks.load(folder, NOW)
    assert body["rejected"] == 0 and len(body["runs"]) == 6
    assert [item["started_at"] for item in body["runs"]][-1] == "2026-11-02T05:00:00Z"
    warm = body["summary"]["http"]["warm"]
    assert warm == {
        "runs": 4,
        "ok": 3,
        "failed": 1,
        "interrupted": 0,
        "median_ttfb_seconds": 0.03,
        "median_total_seconds": 0.5,
        "median_throughput_bits_per_second": 16000.0,
    }
    assert body["summary"]["http"]["direct"]["interrupted"] == 1
    assert body["summary"]["http"]["cold"]["median_ttfb_seconds"] is None
    assert body["summary"]["iperf3"]["baseline"]["median_throughput_bits_per_second"] == 1e8


@pytest.mark.parametrize(
    "document",
    [
        run(extra=1),
        run(schema=2),
        run(kind="ping"),
        run(condition="baseline"),
        run(client="Lab 1"),
        run(family="ipv5"),
        run(started_at="2026-11-02 03:00:00"),
        run(status="ok", ttfb_seconds=None),
        run(bytes=999),
        run(commit=None),
        run(object={"path": "/../etc/passwd", "bytes": 1000, "sha256": SHA}),
        run(object={"path": "/a", "bytes": 1000, "sha256": "x"}),
        run(ttfb_seconds=-1),
        run(ttfb_seconds=True),
        run(bytes=1000.5),
        run(kind="iperf3", condition="baseline"),
        [],
    ],
)
def test_invalid_runs_are_counted_and_never_shown(tmp_path, document):
    folder = tmp_path / "benchmarks"
    write(folder, "run.json", document)
    body = benchmarks.load(folder, NOW)
    assert body["runs"] == [] and body["rejected"] == 1


def test_directory_entries_are_bounded_and_dot_files_ignored(tmp_path, monkeypatch):
    folder = tmp_path / "benchmarks"
    write(folder, ".copying.json", run())
    write(folder, "notes.txt", run())
    write(folder, "big.json", run())
    (folder / "big.json").write_text(" " * (benchmarks.MAX_BYTES + 1))
    (folder / "nested.json").mkdir()
    write(folder, "ok.json", run())
    body = benchmarks.load(folder, NOW)
    assert len(body["runs"]) == 1 and body["rejected"] == 3
    monkeypatch.setattr(benchmarks, "MAX_FILES", 1)
    assert benchmarks.load(folder, NOW)["rejected"] == 4
    assert benchmarks.load(tmp_path / "absent", NOW)["runs"] == []


def test_symlinked_runs_and_directories_are_not_followed(tmp_path):
    target = tmp_path / "elsewhere"
    write(target, "run.json", run())
    folder = tmp_path / "benchmarks"
    folder.mkdir()
    try:
        os.symlink(target / "run.json", folder / "link.json")
        os.symlink(target, tmp_path / "linked")
    except OSError:
        pytest.skip("OS does not permit test symlinks")
    assert benchmarks.load(folder, NOW)["rejected"] == 1
    assert benchmarks.load(tmp_path / "linked", NOW)["runs"] == []


def test_api_reads_the_directory_beside_the_database(db_path):
    write(db_path.parent / "benchmarks", "run.json", run())
    with TestClient(create_app(Settings(db_path))) as client:
        response = client.get("/api/v1/metrics/history?period=benchmarks")
        assert response.status_code == 200
        body = response.json()
        assert body["period"] == "benchmarks" and len(body["runs"]) == 1
        assert str(db_path.parent) not in response.text and "run.json" not in response.text
        for query in ("range=24h", "year=2026", "month=1"):
            response = client.get("/api/v1/metrics/history?period=benchmarks&" + query)
            assert response.status_code == 422
