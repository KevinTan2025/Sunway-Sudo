from datetime import datetime, timezone
import os
import re
import sys

import pytest

from sudo_mirror import rollups, textfile


NOW = datetime(2026, 10, 2, 12, tzinfo=timezone.utc).timestamp()
SAMPLE = re.compile(r"^[a-z_]+(\{[a-z]+=\"[0-9a-z]+\"(,[a-z]+=\"[0-9a-z]+\")*\})? [0-9.]+$")


def line(when, amount=100, method="GET", code=200):
    stamp = datetime.fromtimestamp(when, timezone.utc).isoformat()
    return f"{stamp} {method} {code} {amount} 0.1\n"


@pytest.fixture
def sources(tmp_path):
    paths = dict(
        zip(rollups.SOURCES, (tmp_path / name for name in ("apt.log", "iso.log", "cache.log")))
    )
    for path in paths.values():
        path.write_bytes(b"")
    return paths


def collect(db_path, sources, now):
    rollups.save_with_rollups(db_path, {"generated_at": now}, sources)


def values(content):
    result = {}
    for row in content.splitlines():
        if not row.startswith("#"):
            assert SAMPLE.match(row), row
            name, value = row.rsplit(" ", 1)
            result[name] = float(value)
    return result


def test_totals_span_days_and_keep_every_route_and_class(db_path, sources):
    sources["nginx-apt"].write_text(line(NOW - 86400) + line(NOW, 7) + line(NOW, 5, code=404))
    sources["nginx-iso"].write_text(line(NOW, 300, code=206) + line(NOW, 1, code=503))
    sources["acng"].write_text(f"{int(NOW)}|I|10\n{int(NOW)}|O|30\n{int(NOW)}|E|4\n")
    collect(db_path, sources, NOW)
    target = db_path.parent / "sudo_mirror.prom"
    textfile.write(db_path, target)
    content = target.read_text()
    metrics = values(content)
    assert metrics['sudo_download_requests_total{route="apt"}'] == 3
    assert metrics['sudo_download_requests_total{route="iso"}'] == 2
    assert metrics['sudo_download_bytes_total{route="apt"}'] == 107
    assert metrics['sudo_download_bytes_total{route="iso"}'] == 300
    assert metrics['sudo_download_errors_total{route="apt",class="4xx"}'] == 1
    assert metrics['sudo_download_errors_total{route="iso",class="5xx"}'] == 1
    assert metrics['sudo_download_errors_total{route="iso",class="4xx"}'] == 0
    assert metrics["sudo_cache_served_bytes_total"] == 30
    assert metrics["sudo_cache_upstream_bytes_total"] == 10
    assert metrics["sudo_metrics_collected_timestamp_seconds"] == NOW
    assert content.count("# TYPE ") == 6 and content.endswith("\n")
    for value in (str(sources["nginx-apt"]), "state.sqlite3", "cursor"):
        assert value not in content
    if sys.platform != "win32":
        assert target.stat().st_mode & 0o777 == 0o644
    assert sorted(path.name for path in target.parent.iterdir() if "prom" in path.name) == [
        "sudo_mirror.prom"
    ]


def test_counters_only_grow_with_later_collections(db_path, sources, tmp_path):
    target = tmp_path / "sudo_mirror.prom"
    sources["nginx-apt"].write_text(line(NOW))
    collect(db_path, sources, NOW)
    textfile.write(db_path, target)
    first = values(target.read_text())
    with sources["nginx-apt"].open("a") as stream:
        stream.write(line(NOW + 60, 50))
    collect(db_path, sources, NOW + 60)
    textfile.write(db_path, target)
    second = values(target.read_text())
    for name, value in first.items():
        assert second[name] >= value
    assert second['sudo_download_bytes_total{route="apt"}'] == 150


def test_empty_database_omits_the_collection_time(db_path, tmp_path):
    target = tmp_path / "sudo_mirror.prom"
    textfile.write(db_path, target)
    metrics = values(target.read_text())
    assert "sudo_metrics_collected_timestamp_seconds" not in metrics
    assert set(metrics.values()) == {0}


def test_failed_replacement_keeps_the_previous_file(db_path, tmp_path, monkeypatch):
    target = tmp_path / "sudo_mirror.prom"
    target.write_text("previous\n")

    def fail(*_):
        raise OSError("disk full")

    monkeypatch.setattr(textfile.os, "replace", fail)
    with pytest.raises(OSError):
        textfile.write(db_path, target)
    assert target.read_text() == "previous\n"
    assert [path.name for path in tmp_path.iterdir() if "prom" in path.name] == ["sudo_mirror.prom"]


def test_rejects_names_the_collector_would_ignore_or_follow(db_path, tmp_path):
    with pytest.raises(ValueError):
        textfile.write(db_path, tmp_path / "sudo_mirror.txt")
    real = tmp_path / "real.prom"
    real.write_text("")
    try:
        os.symlink(real, tmp_path / "link.prom")
    except OSError:
        pytest.skip("OS does not permit test symlinks")
    with pytest.raises(ValueError):
        textfile.write(db_path, tmp_path / "link.prom")


def test_cli_exports_after_rollups_and_tolerates_a_missing_directory(
    db_path, sources, tmp_path, monkeypatch, capsys
):
    from sudo_mirror.cli import main

    monkeypatch.setenv("SUDO_DB_PATH", str(db_path))
    arguments = [
        "sudo-mirror",
        "collect",
        "metrics",
        "--rollup",
        "--nginx-log",
        str(sources["nginx-apt"]),
        "--nginx-log",
        str(sources["nginx-iso"]),
        "--acng-log",
        str(sources["acng"]),
        "--textfile",
    ]
    target = tmp_path / "sudo_mirror.prom"
    monkeypatch.setattr(sys, "argv", [*arguments, str(target)])
    assert main() == 0
    assert "sudo_metrics_collected_timestamp_seconds" in target.read_text()
    missing = tmp_path / "absent" / "sudo_mirror.prom"
    monkeypatch.setattr(sys, "argv", [*arguments, str(missing)])
    assert main() == 0
    captured = capsys.readouterr()
    assert "Textfile export skipped" in captured.err and str(missing) not in captured.err
    monkeypatch.setattr(
        sys, "argv", ["sudo-mirror", "collect", "metrics", "--textfile", str(target)]
    )
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 1
