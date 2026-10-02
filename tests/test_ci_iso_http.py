"""Parse the actual continuity-fixture configuration with a real Linux Nginx."""

import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "backend" / "src"))

import ci_iso_interruption as iso


@pytest.mark.skipif(sys.platform != "linux", reason="Real Nginx config requires Linux")
def test_actual_nginx_configuration_accepts_long_immutable_generation_url(tmp_path, monkeypatch):
    binary = os.environ.get("SUDO_TEST_NGINX")
    if not binary:
        pytest.skip("Set SUDO_TEST_NGINX to run the real parser regression")
    assert Path(binary).is_absolute() and Path(binary).is_file()
    monkeypatch.setattr(iso, "BASE", tmp_path)
    old_path = (
        f"/iso/fixtures/{iso.RELEASE}/versions/" + "a" * 64 + "-" + "b" * 12 + "/" + iso.FILENAME
    )
    text = iso.nginx_configuration(SimpleNamespace(published_root=tmp_path / "published"), old_path)
    # Use the guest's actual root-mode config, including its map, regex and alias.
    # -t parses and opens configuration files; it never starts a listener.
    command = (["sudo", "-n"] if os.geteuid() != 0 else []) + [binary, "-t"]
    config = tmp_path / "nginx.conf"
    config.write_text(text)
    fixed = subprocess.run(command + ["-c", str(config)], capture_output=True, timeout=30)
    assert fixed.returncode == 0, fixed.stderr.decode(errors="replace")

    # The same real parser must reject the original map specifically for its
    # undersized bucket, rather than an unrelated filesystem or regex error.
    original = text.replace(" map_hash_bucket_size 512;\n", "")
    assert original != text
    config.write_text(original)
    broken = subprocess.run(command + ["-c", str(config)], capture_output=True, timeout=30)
    assert broken.returncode != 0
    assert b"could not build map_hash" in broken.stderr
    assert b"map_hash_bucket_size" in broken.stderr


@pytest.mark.parametrize(
    ("stderr", "reason"),
    [
        (
            b"private path: could not build map_hash, increase map_hash_bucket_size: 64",
            "map_bucket_too_small",
        ),
        (b'private path: unknown directive "private value"', "unknown_directive"),
        (b"private path: pcre2_compile() failed", "invalid_regex"),
        (b"private path: Permission denied", "permission_denied"),
        (b"private path: No such file or directory", "missing_path"),
        (b"private path and private value", "configuration_invalid"),
    ],
)
def test_nginx_failure_exposes_only_fixed_diagnostic(stderr, reason, monkeypatch):
    result = subprocess.CompletedProcess([], 1, b"private stdout", stderr)
    monkeypatch.setattr(iso.subprocess, "run", lambda *args, **kwargs: result)
    with pytest.raises(iso.recovery.RecoveryError) as error:
        iso.check_nginx_configuration(Path("/private/nginx.conf"))
    assert str(error.value) == "iso_http_nginx_" + reason
    assert "private" not in str(error.value)
