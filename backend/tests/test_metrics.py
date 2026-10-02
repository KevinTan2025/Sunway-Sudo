from datetime import datetime, timezone
import gzip
import json

import pytest

from sudo_mirror.metrics import collect_metrics, MetricsSettings

NOW = 1790928000.0


def nginx_line(offset=0, method="GET", status=200, amount=1000):
    return f"{datetime.fromtimestamp(NOW + offset, timezone.utc).isoformat()} {method} {status} {amount} 0.123\n"


def test_dedicated_download_bytes_exclude_head_redirect_and_errors(tmp_path):
    path = tmp_path / "apt.log"
    path.write_text(
        nginx_line(-100, amount=20)
        + nginx_line(-100, status=206, amount=30)
        + nginx_line(-10, method="HEAD", amount=999)
        + nginx_line(-5, status=404, amount=999)
        + nginx_line(-3, status=502, amount=999)
        + nginx_line(-1, status=308, amount=999)
    )
    result = collect_metrics(MetricsSettings(nginx_logs=(path,)), now=NOW)
    source = result["sources"]["nginx"]
    assert source["requests"] == 6 and source["download_bytes"] == 50
    assert source["http_4xx"] == source["http_5xx"] == 1
    assert source["peak_completed_bytes_per_second"] == 50
    assert result["stats"] == {"download_bytes": 50, "cache_hit_ratio": None}


def test_acng_request_estimate_is_distinct_from_byte_reuse(tmp_path):
    path = tmp_path / "apt-cacher.log"
    path.write_text(
        f"{int(NOW - 10)}|I|100\n{int(NOW - 9)}|O|100\n{int(NOW - 8)}|O|300\n{int(NOW - 5)}|E|10\n"
    )
    result = collect_metrics(MetricsSettings(acng_logs=(path,)), now=NOW)
    acng = result["sources"]["acng"]
    assert acng["cache_hit_ratio"] == 0.5
    assert acng["byte_reuse_ratio"] == 0.75
    assert acng["error_bytes"] == 10
    assert acng["upstream_bytes"] == 100 and acng["served_bytes"] == 400
    assert acng["cache_hit_ratio_basis"] == "acng_log_request_efficiency_estimate"
    assert result["stats"]["download_bytes"] is None


def test_empty_missing_old_logs_are_unknown_not_zero(tmp_path):
    empty, old = tmp_path / "empty", tmp_path / "old"
    empty.touch()
    old.write_text(nginx_line(-100000))
    for path in (empty, old, tmp_path / "missing"):
        result = collect_metrics(MetricsSettings(nginx_logs=(path,), acng_logs=(empty,)), now=NOW)
        assert result["stats"] == {"download_bytes": None, "cache_hit_ratio": None}


def test_zero_payload_observed_is_real_zero(tmp_path):
    path = tmp_path / "apt.log"
    path.write_text(nginx_line(-1, method="HEAD", amount=0))
    result = collect_metrics(MetricsSettings(nginx_logs=(path,)), now=NOW)
    assert result["stats"]["download_bytes"] == 0
    assert result["sources"]["nginx"]["requests"] == 1


def test_rotations_and_window_boundaries(tmp_path):
    old, current = tmp_path / "apt.log.1.gz", tmp_path / "apt.log"
    with gzip.open(old, "wt") as source:
        source.write(nginx_line(-86401, amount=900) + nginx_line(-86400, amount=5))
    current.write_text(nginx_line(-1, amount=7))
    result = collect_metrics(MetricsSettings(nginx_logs=(old, current)), now=NOW)
    assert result["stats"]["download_bytes"] == 12
    assert result["sources"]["nginx"]["coverage"] == "bounded_log_window"


@pytest.mark.parametrize(
    "line",
    [
        "1790927999|O|100|192.0.2.5|secret/url\n",
        "1790927999|O|-1\n",
        "1790927999|O|100",
        "invalid\n",
    ],
)
def test_private_malformed_or_partial_log_never_leaks_or_undercounts(tmp_path, line):
    path = tmp_path / "apt-cacher.log"
    path.write_text(line)
    result = collect_metrics(MetricsSettings(acng_logs=(path,)), now=NOW)
    assert result["stats"]["cache_hit_ratio"] is None
    assert result["sources"]["acng"]["state"] == "source_unavailable_or_invalid"
    assert "secret" not in json.dumps(result) and "192.0.2.5" not in json.dumps(result)
    assert str(path) not in json.dumps(result)


def test_one_missing_explicit_rotation_invalidates_whole_source(tmp_path):
    path = tmp_path / "apt.log"
    path.write_text(nginx_line(-1))
    result = collect_metrics(MetricsSettings(nginx_logs=(path, tmp_path / "missing")), now=NOW)
    assert result["stats"]["download_bytes"] is None


def test_bounded_decompression(tmp_path):
    path = tmp_path / "apt.log.gz"
    with gzip.open(path, "wt") as source:
        source.write(nginx_line(-1) * 100)
    result = collect_metrics(MetricsSettings(nginx_logs=(path,), max_log_bytes=1024), now=NOW)
    assert result["stats"]["download_bytes"] is None


def test_error_only_acng_cannot_claim_cache_hit_zero(tmp_path):
    path = tmp_path / "acng.log"
    path.write_text(f"{int(NOW - 1)}|E|100\n")
    result = collect_metrics(MetricsSettings(acng_logs=(path,)), now=NOW)
    assert result["stats"]["cache_hit_ratio"] is None
    assert result["sources"]["acng"]["error_bytes"] == 100


def test_bad_duration_cannot_turn_into_throughput(tmp_path):
    path = tmp_path / "apt.log"
    path.write_text(nginx_line(-1).replace("0.123", "nan"))
    result = collect_metrics(MetricsSettings(nginx_logs=(path,)), now=NOW)
    assert result["stats"]["download_bytes"] is None
