"""Recovery-harness refusal boundaries; real service acceptance requires QEMU."""

from hashlib import sha256
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import urllib.error

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import ci_recovery_apt as apt
import ci_recovery_platform as platform


@pytest.mark.parametrize("logical,allocated", [(4096, 3584), (3584, 4096)])
def test_storage_refuses_sparse_or_wrong_size_image_with_path_free_diagnostic(
    logical, allocated, monkeypatch
):
    image = SimpleNamespace(
        stat=lambda: SimpleNamespace(st_size=logical, st_blocks=allocated // 512),
        is_symlink=lambda: False,
    )
    monkeypatch.setattr(platform, "IMAGES", {"iso": (image, Path("/private-fixture"), 4096)})
    monkeypatch.setattr(
        platform.shutil, "disk_usage", lambda _: SimpleNamespace(free=3 * platform.GIB)
    )
    with pytest.raises(platform.StorageFailure, match="platform_image_not_reserved") as caught:
        platform.storage()
    assert caught.value.storage == {
        "image": "iso",
        "expected_bytes": 4096,
        "logical_bytes": logical,
        "allocated_bytes": allocated,
    }
    assert "private" not in json.dumps(caught.value.storage)


@pytest.mark.parametrize(
    "filename",
    (
        "../../secret",
        "/pool/main/b/base-files/x.deb",
        "pool/main/b/base-files/base-files_13.1_arm64.deb",
    ),
)
def test_signed_package_metadata_cannot_select_unbounded_or_external_file(filename):
    with pytest.raises(apt.recovery.RecoveryError, match="metadata_invalid"):
        apt.package_metadata(f"Filename: {filename}\nSHA256: {'a' * 64}\nSize: 100\n")


def test_cache_log_deltas_distinguish_real_upstream_io_and_reuse():
    before = ["100|I|50"]
    cold = before + ["101|I|100", "101|O|100"]
    warm = cold + ["102|O|100"]
    assert apt.log_delta(before, cold) == {
        "incoming_records": 1,
        "outgoing_records": 1,
        "incoming_bytes": 100,
        "outgoing_bytes": 100,
    }
    assert apt.log_delta(cold, warm) == {
        "incoming_records": 0,
        "outgoing_records": 1,
        "incoming_bytes": 0,
        "outgoing_bytes": 100,
    }
    with pytest.raises(apt.recovery.RecoveryError, match="window_changed"):
        apt.log_delta(before, warm[1:])
    with pytest.raises(apt.recovery.RecoveryError, match="format_invalid"):
        apt.log_delta([], ["102|O|-5"])


def test_configured_destination_with_existing_grafana_database_is_rejected(monkeypatch):
    monkeypatch.setattr(
        platform,
        "run",
        lambda args, **kw: b"inactive\n" if "--property=ActiveState" in args else b"disabled\n",
    )
    monkeypatch.setattr(
        platform.Path,
        "exists",
        lambda path: path.as_posix() == "/var/lib/sudometrics/grafana/grafana.db",
    )
    with pytest.raises(platform.recovery.RecoveryError, match="initialized_before_restore"):
        platform.verify_unstarted()


def test_changed_old_secret_refuses_activation_before_any_service_command(tmp_path, monkeypatch):
    monkeypatch.setattr(platform, "BASE", tmp_path)
    secret = tmp_path / "secret"
    secret.write_bytes(b"changed")
    (tmp_path / "expected.json").write_text(
        json.dumps({"configuration": {"grafana-admin-password": sha256(b"old").hexdigest()}})
    )
    monkeypatch.setattr(
        platform.recovery, "ENTRIES", {"grafana-admin-password": SimpleNamespace(path=str(secret))}
    )
    commands = []
    monkeypatch.setattr(platform, "run", lambda args, **kwargs: commands.append(args))
    with pytest.raises(platform.recovery.RecoveryError, match="credential_differs"):
        platform.restore_monitoring("a" * 40)
    assert commands == []


def test_https_client_refuses_real_development_dns_before_reading_credentials(monkeypatch):
    monkeypatch.setattr(
        platform.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("45.77.174.139", 443))],
    )
    opened = []
    monkeypatch.setattr(platform.urllib.request, "build_opener", lambda *args: opened.append(args))
    with pytest.raises(
        platform.recovery.RecoveryError, match="private_guest_https_identity_invalid"
    ):
        platform.request("https://dev.sudo.kevin.moe/api/v1/status", authenticated=True)
    assert opened == []


def test_full_https_iso_must_match_the_signed_candidate_digest(tmp_path, monkeypatch):
    item = {
        "download_url": "https://dev.sudo.kevin.moe/iso/test.iso",
        "bytes": 4,
        "sha256": sha256(b"good").hexdigest(),
    }
    monkeypatch.setattr(platform, "BASE", tmp_path)
    monkeypatch.setattr(platform, "endpoint_identity", lambda: None)
    monkeypatch.setattr(platform, "publication", lambda: item)

    def response(url, authenticated=False, **kwargs):
        if not authenticated:
            raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)
        body = io.BytesIO(b"evil")
        body.status = 200
        return body

    monkeypatch.setattr(platform, "request", response)
    with pytest.raises(platform.recovery.RecoveryError, match="full_checksum_mismatch"):
        platform.verify_iso_http(full=True)
    assert not (tmp_path / "official-iso.json").exists()
