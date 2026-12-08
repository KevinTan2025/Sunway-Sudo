import json
import os
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest
from iso_fixtures import FILENAME, RELEASE, signed_source
from sudo_mirror.database import connect
from sudo_mirror.iso.config import MAX_TRANSFER_BYTES, IsoSettings
from sudo_mirror.iso.discovery import Discovery
from sudo_mirror.iso.publication import Publisher
from sudo_mirror.iso.transfer import TransferFailure, TransferPlan, build_plan, execute
from sudo_mirror.iso.trust import IntegrityError
from sudo_mirror.iso.tunasync import TransferError, transfer_result
from sudo_mirror.iso.worker import IsoWorker


def settings(tmp_path, **options):
    options.setdefault("curl_binary", str(tmp_path / "curl"))
    options.setdefault("rsync_binary", str(tmp_path / "rsync"))
    return IsoSettings(
        staging_root=tmp_path / "staging",
        published_root=tmp_path / "published",
        lock_root=tmp_path / "locks",
        keyrings={"Ubuntu": tmp_path / "ubuntu.gpg", "Debian": tmp_path / "debian.gpg"},
        public_base_url="https://mirror.example",
        **options,
    )


def fixture_plan(tmp_path):
    return TransferPlan(
        filename=FILENAME,
        declared_bytes=4,
        max_iso_bytes=8 * 1024**3,
        https_url=f"http://127.0.0.1:12345/{FILENAME}",
        rsync_url=f"rsync://127.0.0.1:12346/iso/{FILENAME}",
        fixture=True,
        curl_binary=str(tmp_path / "curl"),
        rsync_binary=str(tmp_path / "rsync"),
        timeout_seconds=30,
    )


@pytest.mark.parametrize("size", [8 * 1024**3, 8 * 1024**3 + 1, 10 * 1024**3])
def test_production_size_limit_survives_the_serialized_transfer_boundary(tmp_path, size):
    configured = settings(tmp_path, fixture=True, max_iso_bytes=MAX_TRANSFER_BYTES)
    plan = build_plan(
        configured,
        {
            "release_id": RELEASE,
            "filename": FILENAME,
            "source_url": f"http://127.0.0.1:12345/{FILENAME}",
            "declared_bytes": size,
        },
    )
    restored = TransferPlan(**json.loads(json.dumps(asdict(plan))))
    restored.validate()
    assert restored.max_iso_bytes == configured.max_iso_bytes == 10 * 1024**3
    assert restored.declared_bytes == size


def test_a_smaller_configured_limit_is_not_replaced_by_the_production_ceiling(tmp_path):
    configured = settings(tmp_path, fixture=True)
    assert configured.max_iso_bytes == 8 * 1024**3
    with pytest.raises(IntegrityError, match="Invalid bounded transfer plan"):
        build_plan(
            configured,
            {
                "release_id": RELEASE,
                "filename": FILENAME,
                "source_url": f"http://127.0.0.1:12345/{FILENAME}",
                "declared_bytes": 8 * 1024**3 + 1,
            },
        )


@pytest.mark.parametrize("limit", [0, -1, True, 8.0 * 1024**3, 10 * 1024**3 + 1])
def test_configuration_cannot_remove_or_raise_the_hard_transfer_ceiling(tmp_path, limit):
    with pytest.raises(ValueError, match="Invalid ISO capacity bounds"):
        settings(tmp_path, max_iso_bytes=limit)


@pytest.mark.parametrize(
    "changes",
    [
        {"max_iso_bytes": True},
        {"max_iso_bytes": 10.0 * 1024**3},
        {"max_iso_bytes": 10 * 1024**3 + 1},
        {"max_iso_bytes": 3},
        {"max_iso_bytes": 10 * 1024**3, "declared_bytes": 10 * 1024**3 + 1},
    ],
)
def test_serialized_size_policy_is_rejected_before_any_transfer(tmp_path, monkeypatch, changes):
    monkeypatch.chdir(tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("An invalid plan must not start rsync or curl")

    monkeypatch.setattr("sudo_mirror.iso.transfer.subprocess.run", forbidden)
    document = asdict(fixture_plan(tmp_path)) | changes
    restored = TransferPlan(**json.loads(json.dumps(document)))
    with pytest.raises(IntegrityError, match="Invalid bounded transfer plan"):
        execute(restored)
    assert not (tmp_path / FILENAME).exists()


@pytest.mark.parametrize(
    ("distribution", "version", "variant", "point", "prefix"),
    [
        ("Ubuntu", version, variant, version + ".5", "")
        for version in ("22.04", "24.04", "26.04")
        for variant in ("desktop", "server")
    ]
    + [
        ("Debian", "11", "dvd-1", "11.11.0", "/cdimage/archive/"),
        ("Debian", "12", "dvd-1", "12.15.0", "/cdimage/archive/"),
        ("Debian", "13", "dvd-1", "13.7.0", "/debian-cd/"),
    ],
)
def test_every_supported_identity_maps_to_its_exact_official_rsync_object(
    tmp_path, distribution, version, variant, point, prefix
):
    if distribution == "Ubuntu":
        flavor = "desktop" if variant == "desktop" else "live-server"
        filename = f"ubuntu-{point}-{flavor}-amd64.iso"
        directory = f"https://releases.ubuntu.com/{version}/"
        expected = f"rsync://rsync.releases.ubuntu.com/releases/{version}/{filename}"
    else:
        filename = f"debian-{point}-amd64-DVD-1.iso"
        directory = f"https://cdimage.debian.org{prefix}{point}/amd64/iso-dvd/"
        expected = directory.replace("https://", "rsync://") + filename
    item = {
        "distribution": distribution,
        "version": version,
        "variant": variant,
        "filename": filename,
        "manifest_url": directory + "SHA256SUMS",
        "source_url": directory + filename,
        "declared_bytes": 4096,
    }
    assert build_plan(settings(tmp_path), item).rsync_url == expected
    item["manifest_url"] = "https://releases.ubuntu.com/other/SHA256SUMS"
    with pytest.raises(IntegrityError):
        build_plan(settings(tmp_path), item)


@pytest.mark.parametrize("host", ["gemmei.ftp.acc.umu.se", "saimei.ftp.acc.umu.se"])
def test_debian_redirect_backends_still_transfer_from_the_official_rsync_object(tmp_path, host):
    filename = "debian-13.8.0-amd64-DVD-1.iso"
    directory = "/debian-cd/13.8.0/amd64/iso-dvd/"
    item = {
        "distribution": "Debian",
        "version": "13",
        "variant": "dvd-1",
        "filename": filename,
        "manifest_url": "https://cdimage.debian.org" + directory + "SHA256SUMS",
        "source_url": f"https://{host}{directory}{filename}",
        "declared_bytes": 4096,
    }
    plan = build_plan(settings(tmp_path), item)
    assert plan.rsync_url == "rsync://cdimage.debian.org" + directory + filename
    assert plan.https_url == item["source_url"]
    for other in ("ftp.acc.umu.se", "saimei.ftp.acc.umu.se.evil.invalid", "mirror.example.org"):
        item["source_url"] = f"https://{other}{directory}{filename}"
        with pytest.raises(IntegrityError):
            build_plan(settings(tmp_path), item)


@pytest.mark.parametrize(
    "source",
    [
        "rsync://example.org/iso/object.iso",
        "rsync://127.0.0.1:0/iso/object.iso",
        "rsync://127.0.0.1/iso/../object.iso",
        "rsync://127.0.0.1/iso/object.iso?other=1",
        "rsync://127.0.0.1/iso/%2fobject.iso",
        "rsync://user@127.0.0.1/iso/object.iso",
        "rsync://127.0.0.1/iso/",
    ],
)
def test_fixture_configuration_cannot_be_an_arbitrary_rsync_proxy(tmp_path, source):
    with pytest.raises(ValueError):
        settings(tmp_path, fixture=True, fixture_rsync_sources={RELEASE: source})


def test_loopback_rsync_configuration_is_never_accepted_as_upstream(tmp_path):
    with pytest.raises(ValueError):
        settings(
            tmp_path,
            fixture_rsync_sources={RELEASE: f"rsync://127.0.0.1/iso/{FILENAME}"},
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"rsync_url": None},
        {"rsync_url": f"rsync://example.org/releases/24.04/{FILENAME}"},
        {"rsync_url": f"rsync://rsync.releases.ubuntu.com:8080/releases/24.04/{FILENAME}"},
        {"rsync_url": f"rsync://rsync.releases.ubuntu.com/releases/22.04/{FILENAME}"},
        {"https_url": f"https://releases.ubuntu.com/22.04/{FILENAME}"},
        {"filename": "../image.iso"},
        {"declared_bytes": True},
    ],
)
def test_serialized_plan_cannot_change_origin_or_image_identity(tmp_path, changes):
    plan = replace(
        fixture_plan(tmp_path),
        fixture=False,
        https_url=f"https://releases.ubuntu.com/24.04/{FILENAME}",
        rsync_url=f"rsync://rsync.releases.ubuntu.com/releases/24.04/{FILENAME}",
    )
    with pytest.raises(IntegrityError):
        replace(plan, **changes).validate()


@pytest.mark.parametrize("code", [10, 12, 30, 35])
def test_only_transport_errors_fall_back_within_the_same_deadline(tmp_path, monkeypatch, code):
    monkeypatch.chdir(tmp_path)
    clock = iter((100, 100, 115))
    monkeypatch.setattr("sudo_mirror.iso.transfer.time.monotonic", lambda: next(clock))
    calls = []

    def run(argv, **options):
        calls.append((argv, options))
        if len(calls) == 1:
            Path(FILENAME).write_bytes(b"partial")
            assert "--copy-links" in argv
            assert "--max-size=4" in argv
            assert not any(x.startswith("--delete") or x in ("-r", "--recursive") for x in argv)
            return SimpleNamespace(returncode=code)
        assert not Path(FILENAME).exists()
        assert options["timeout"] == 15
        assert argv[argv.index("--max-time") + 1] == "15"
        assert argv[argv.index("--max-filesize") + 1] == "4"
        Path(FILENAME).write_bytes(b"data")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("sudo_mirror.iso.transfer.subprocess.run", run)
    assert execute(fixture_plan(tmp_path)) == {
        "method": "https",
        "fallback_reason": "rsync_network_failure",
        "rsync_exit_code": code,
        "bytes": 4,
    }
    assert len(calls) == 2


@pytest.mark.parametrize("code", [1, 3, 11, 23, 24])
def test_missing_content_partial_transfer_and_local_errors_do_not_switch_source(
    tmp_path, monkeypatch, code
):
    monkeypatch.chdir(tmp_path)
    calls = []

    def run(argv, **_):
        calls.append(argv)
        return SimpleNamespace(returncode=code)

    monkeypatch.setattr("sudo_mirror.iso.transfer.subprocess.run", run)
    with pytest.raises(TransferFailure, match="transfer_failed"):
        execute(fixture_plan(tmp_path))
    assert len(calls) == 1


@pytest.mark.parametrize("failure", ["timeout", "tool", "size", "deadline"])
def test_an_exhausted_or_invalid_attempt_cannot_start_an_https_retry(
    tmp_path, monkeypatch, failure
):
    monkeypatch.chdir(tmp_path)
    calls = []
    if failure == "deadline":
        clock = iter((100, 100, 131))
        monkeypatch.setattr("sudo_mirror.iso.transfer.time.monotonic", lambda: next(clock))

    def run(argv, **_):
        calls.append(argv)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(argv, 30)
        if failure == "tool":
            raise FileNotFoundError()
        if failure == "size":
            Path(FILENAME).write_bytes(b"incorrect size")
            return SimpleNamespace(returncode=0)
        return SimpleNamespace(returncode=10)

    monkeypatch.setattr("sudo_mirror.iso.transfer.subprocess.run", run)
    with pytest.raises(TransferFailure):
        execute(fixture_plan(tmp_path))
    assert len(calls) == 1


@pytest.mark.parametrize(
    "result",
    [
        {"method": "https", "fallback_reason": None, "rsync_exit_code": None, "bytes": 4},
        {
            "method": "rsync",
            "fallback_reason": "rsync_network_failure",
            "rsync_exit_code": 10,
            "bytes": 4,
        },
        {
            "method": "https",
            "fallback_reason": "rsync_network_failure",
            "rsync_exit_code": 23,
            "bytes": 4,
        },
        {"method": [], "fallback_reason": None, "rsync_exit_code": None, "bytes": 4},
        {"method": "rsync", "fallback_reason": None, "rsync_exit_code": None, "bytes": 3},
    ],
)
def test_executor_rejects_a_forged_or_incomplete_transfer_result(tmp_path, result):
    path = tmp_path / "transfer-result.json"
    path.write_text(json.dumps(result))
    with pytest.raises(TransferError):
        transfer_result(path, fixture_plan(tmp_path))
    path.write_text("incomplete JSON")
    with pytest.raises(TransferError):
        transfer_result(path, fixture_plan(tmp_path))


@contextmanager
def loopback_rsync(tmp_path, source):
    binary = shutil.which("rsync")
    assert binary, "Linux ISO transfer acceptance requires the real rsync binary"
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    config = tmp_path / "rsyncd.conf"
    # Explicit gid invokes setgroups even when it names the current group.
    # Unprivileged runners must retain the daemon's existing credentials.
    credentials = f"uid = {os.getuid()}\ngid = {os.getgid()}\n" if os.geteuid() == 0 else ""
    config.write_text(
        f"pid file = {tmp_path / 'rsyncd.pid'}\n"
        f"log file = {tmp_path / 'rsyncd.log'}\n"
        "use chroot = no\n"
        f"{credentials}"
        "[iso]\n"
        f"path = {source}\n"
        "read only = yes\nlist = no\n"
        "hosts allow = 127.0.0.1\nhosts deny = *\n"
    )
    process = subprocess.Popen(
        [
            binary,
            "--daemon",
            "--no-detach",
            "--address=127.0.0.1",
            f"--port={port}",
            f"--config={config}",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 5
        while True:
            assert process.poll() is None, process.communicate()
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                assert time.monotonic() < deadline, "loopback rsync daemon did not start"
                time.sleep(0.05)
        yield f"rsync://127.0.0.1:{port}/iso/{FILENAME}"
    finally:
        process.terminate()
        process.communicate(timeout=5)


def fixture_transfer_diagnostics(tmp_path):
    # Only this disposable fixture's bounded logs enter failed test assertions.
    # Production attempts keep their private staging diagnostics unchanged.
    paths = [tmp_path / "rsyncd.log", *tmp_path.glob("staging/*/*.log")]
    paths.extend(tmp_path.glob("staging/*/logs/*.log"))
    return {
        str(path.relative_to(tmp_path)): path.read_text(errors="replace")[-4096:]
        for path in paths
        if path.is_file() and not path.is_symlink()
    }


@pytest.mark.skipif(
    os.name != "posix" or not os.environ.get("SUDO_TEST_TUNASYNC"),
    reason="Requires the pinned Linux tunasync binary and real loopback rsync daemon",
)
@pytest.mark.parametrize("mode", ["rsync", "fallback", "missing", "corrupt"])
def test_real_rsync_and_https_fallback_preserve_signature_hash_publication_guard(
    db_path, tmp_path, monkeypatch, mode
):
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src"))
    with signed_source(tmp_path) as fixture:
        source = fixture["source"]
        if mode == "rsync":
            (source / FILENAME).rename(source / "actual.iso")
            (source / FILENAME).symlink_to("actual.iso")
        with loopback_rsync(tmp_path, source) as url:
            if mode == "fallback":
                with socket.socket() as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    url = f"rsync://127.0.0.1:{reservation.getsockname()[1]}/iso/{FILENAME}"
            config = replace(
                fixture["settings"],
                tunasync_binary=os.environ["SUDO_TEST_TUNASYNC"],
                curl_binary=shutil.which("curl"),
                rsync_binary=shutil.which("rsync"),
                fixture_rsync_sources={RELEASE: url},
            )
            discovery = Discovery(db_path, config)
            discovery.check(RELEASE)
            root = Publisher(db_path, config).release_root(RELEASE)
            previous = None
            if mode == "corrupt":
                initial = IsoWorker(db_path, config).once()
                assert initial["status"] == "published", {
                    "result": initial,
                    "diagnostics": fixture_transfer_diagnostics(tmp_path),
                }
                previous = os.readlink(root / "current")
                fixture["sign"](b"Y" + fixture["payload"][1:])
                discovery.check(RELEASE)
                (source / FILENAME).write_bytes(b"X" + fixture["payload"][1:])
            elif mode == "missing":
                (source / FILENAME).unlink()
            result = IsoWorker(db_path, config).once()
            iso_gets = fixture["requests"].count(("GET", "/" + FILENAME))
            if mode in {"missing", "corrupt"}:
                assert result["status"] == "failed", result
                assert result["reason"] == (
                    "integrity_failed" if mode == "corrupt" else "transfer_failed"
                )
                assert iso_gets == 0
                if previous:
                    assert os.readlink(root / "current") == previous
                    assert (root / "current" / FILENAME).read_bytes() == fixture["payload"]
                else:
                    assert not (root / "current").exists()
            else:
                assert result["status"] == "published", {
                    "result": result,
                    "diagnostics": fixture_transfer_diagnostics(tmp_path),
                }
                assert result["executor"]["attempts"] == 1
                assert result["executor"]["engine"] == "tunasync-v0.10.0/" + (
                    "rsync" if mode == "rsync" else "https-fallback"
                )
                assert iso_gets == (0 if mode == "rsync" else 1)
                target = root / "current" / FILENAME
                assert target.is_file() and not target.is_symlink()
                assert sha256(target.read_bytes()).digest() == sha256(fixture["payload"]).digest()
                with connect(db_path, readonly=True) as connection:
                    attempt = connection.execute(
                        "SELECT engine,outcome,verified_at FROM job_attempts ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                    assert attempt["engine"] == result["executor"]["engine"]
                    assert attempt["outcome"] == "published" and attempt["verified_at"] is not None
