from dataclasses import replace
from hashlib import sha256

import pytest

from sudo_mirror.database import connect, transaction
from sudo_mirror.iso.discovery import Discovery
from sudo_mirror.iso.sources import approved_url, latest_debian_directory, select_image
from sudo_mirror.iso.trust import IntegrityError, verify_signature
from sudo_mirror.queue import Queue
from iso_fixtures import FILENAME, RELEASE, signed_source


def test_real_signature_is_required_before_queueing(db_path, tmp_path):
    with signed_source(tmp_path) as fixture:
        detector = Discovery(db_path, fixture["settings"])
        first = detector.check(RELEASE)
        second = detector.check(RELEASE)
        assert first["disposition"] == "queued"
        assert second["disposition"] == "deduplicated"
        assert len(Queue(db_path).list_jobs()) == 1
        assert first["signer_fingerprint"] == fixture["fingerprint"]
        assert ("GET", "/" + FILENAME) not in fixture["requests"]
        with connect(db_path, readonly=True) as connection:
            assert (
                connection.execute("SELECT state FROM releases WHERE id=?", (RELEASE,)).fetchone()[
                    0
                ]
                == "UPDATE_PENDING"
            )
        (fixture["source"] / "SHA256SUMS").write_bytes(b"tampered\n")
        with pytest.raises(IntegrityError):
            detector.check(RELEASE)
        assert len(Queue(db_path).list_jobs()) == 1
        with connect(db_path, readonly=True) as connection:
            assert (
                connection.execute(
                    "SELECT consecutive_check_failures FROM releases WHERE id=?", (RELEASE,)
                ).fetchone()[0]
                == 1
            )


def test_valid_but_unapproved_key_is_rejected(db_path, tmp_path):
    with signed_source(tmp_path) as fixture:
        settings = replace(
            fixture["settings"], fingerprints={"Ubuntu": ("0" * 40,), "Debian": ("0" * 40,)}
        )
        with pytest.raises(IntegrityError):
            Discovery(db_path, settings).check(RELEASE)
        assert Queue(db_path).list_jobs() == []


def test_disabled_transfer_checks_signed_metadata_without_fake_publication(db_path, tmp_path):
    with signed_source(tmp_path, enabled=False) as fixture:
        assert (
            Discovery(db_path, fixture["settings"]).check(RELEASE)["disposition"]
            == "discovered_only"
        )
        assert Queue(db_path).list_jobs() == []
        with connect(db_path, readonly=True) as connection:
            row = connection.execute(
                "SELECT state,published_at,provenance FROM releases WHERE id=?", (RELEASE,)
            ).fetchone()
            assert tuple(row) == ("not_configured", None, "fixture")


def test_return_to_published_fingerprint_cancels_obsolete_unstarted_work(db_path, tmp_path):
    with signed_source(tmp_path) as fixture:
        detector = Discovery(db_path, fixture["settings"])
        fingerprint = sha256((fixture["source"] / "SHA256SUMS").read_bytes()).hexdigest()
        with transaction(db_path) as connection:
            connection.execute(
                "UPDATE releases SET published_fingerprint=? WHERE id=?", (fingerprint, RELEASE)
            )
        Queue(db_path).enqueue(RELEASE, "f" * 64, provenance="fixture")
        assert detector.check(RELEASE)["disposition"] == "unchanged"
        assert Queue(db_path).claim("worker") is None


def test_selects_highest_signed_point_version_per_variant():
    manifest = (
        "a" * 64
        + " *ubuntu-24.04.5-live-server-amd64.iso\n"
        + "b" * 64
        + " *ubuntu-24.04.5.1-desktop-amd64.iso\n"
        + "c" * 64
        + " *ubuntu-24.04.3-live-server-amd64.iso\n"
    ).encode()
    assert (
        select_image(
            manifest, distribution="Ubuntu", version="24.04", variant="server"
        ).point_version
        == "24.04.5"
    )
    assert (
        select_image(
            manifest, distribution="Ubuntu", version="24.04", variant="desktop"
        ).point_version
        == "24.04.5.1"
    )
    conflicting = manifest + ("d" * 64 + " *ubuntu-24.04.5-live-server-amd64.iso\n").encode()
    with pytest.raises(IntegrityError):
        select_image(conflicting, distribution="Ubuntu", version="24.04", variant="server")


@pytest.mark.parametrize(
    "url",
    [
        "http://releases.ubuntu.com/24.04/",
        "https://evil.invalid/a.iso",
        "https://releases.ubuntu.com/../secret",
        "https://releases.ubuntu.com/%2e%2e/secret",
        "https://user@releases.ubuntu.com/a",
        "https://releases.ubuntu.com/a?q=1",
        "https://ftp.acc.umu.se/debian-cd/13.8.0/amd64/iso-dvd/a.iso",
        "https://a.b.ftp.acc.umu.se/debian-cd/13.8.0/amd64/iso-dvd/a.iso",
        "https://saimei.ftp.acc.umu.se.evil.invalid/debian-cd/a.iso",
        "https://saimei-ftp.acc.umu.se/debian-cd/a.iso",
        "http://saimei.ftp.acc.umu.se/debian-cd/a.iso",
        "https://saimei.ftp.acc.umu.se:8443/debian-cd/a.iso",
    ],
)
def test_sources_reject_untrusted_or_ambiguous_urls(url):
    with pytest.raises(IntegrityError):
        approved_url(url)


@pytest.mark.parametrize("host", ["gemmei.ftp.acc.umu.se", "saimei.ftp.acc.umu.se"])
def test_sources_accept_debian_image_backends(host):
    url = f"https://{host}/debian-cd/13.8.0/amd64/iso-dvd/debian-13.8.0-amd64-DVD-1.iso"
    assert approved_url(url) == url


def test_debian_archive_selection_matches_major_and_numeric_version():
    directory = latest_debian_directory(
        "12",
        {
            "https://cdimage.debian.org/cdimage/archive/": b'<a href="12.9.0/">old</a><a href="12.15.0/">new</a><a href="13.7.0/">other</a>'
        },
    )
    assert directory.endswith("/12.15.0/amd64/iso-dvd/")
