from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import threading
from types import SimpleNamespace
from urllib.error import HTTPError, URLError

import pytest

from sudo_mirror import packages

NOW = 1790928000.0
SIGNER = "A" * 40


def metadata(family, suite, *, issued=NOW - 100, expires=NOW + 86400):
    components = (
        "main restricted universe multiverse"
        if family == "ubuntu"
        else "main contrib non-free non-free-firmware"
    )
    if family == "debian" and suite.endswith("-security"):
        components = " ".join("updates/" + item for item in components.split())
    codename = suite.split("-", 1)[0] if family == "ubuntu" else suite
    valid_until = "" if expires is None else f"Valid-Until: {formatdate(expires, usegmt=True)}\n"
    return (
        f"Origin: {family.title()}\nSuite: {suite}\nCodename: {codename}\n"
        f"Date: {formatdate(issued, usegmt=True)}\n{valid_until}"
        f"Architectures: amd64 arm64\nComponents: {components}\nSHA256:\n abc 3 main/binary-amd64/Packages\n"
    ).encode()


@pytest.fixture
def settings(tmp_path):
    keyring = tmp_path / "trusted.gpg"
    keyring.write_bytes(b"fixture public keyring")
    return packages.PackageSettings(
        keyrings={"ubuntu": keyring, "debian": keyring}, public_base_url="https://dev.example.test"
    )


@pytest.fixture
def healthy(monkeypatch):
    def fetch(origin, route, suite, timeout):
        return metadata(route.split("-", 1)[0], suite)

    monkeypatch.setattr(packages, "_fetch", fetch)
    monkeypatch.setattr(packages, "_verify", lambda data, keyring, settings: (data, [SIGNER]))


def test_six_release_results_require_all_three_routes(settings, healthy):
    result = packages.collect_packages(settings, now=NOW)
    assert len(result) == 6
    assert sum(len(row["checks"]) for row in result) == 18
    assert all(row["health"] == "available" for row in result)
    assert all(check["signature_verified"] for row in result for check in row["checks"])
    assert result[0]["base_url"] == "https://dev.example.test/ubuntu/"
    assert result[-1]["id"] == "debian-13-amd64"


def test_missing_keyring_never_probes_or_claims_available(tmp_path, monkeypatch):
    monkeypatch.setattr(
        packages, "_fetch", lambda *args: pytest.fail("network must not be attempted")
    )
    result = packages.collect_packages(
        packages.PackageSettings(keyrings={"ubuntu": tmp_path / "u", "debian": tmp_path / "d"}),
        now=NOW,
    )
    assert {row["health"] for row in result} == {"unknown"}
    assert all(
        check["reason"] == "trusted_keyring_unavailable"
        for row in result
        for check in row["checks"]
    )


def test_one_failed_route_degrades_only_affected_release(settings, healthy, monkeypatch):
    original = packages._fetch

    def fetch(origin, route, suite, timeout):
        if suite == "noble-security":
            raise HTTPError("http://127.0.0.1:8081/private", 502, "upstream secret", None, None)
        return original(origin, route, suite, timeout)

    monkeypatch.setattr(packages, "_fetch", fetch)
    result = packages.collect_packages(settings, now=NOW)
    assert [row["health"] for row in result] == [
        "available",
        "degraded",
        "available",
        "available",
        "available",
        "available",
    ]
    assert "private" not in str(result) and "secret" not in str(result)


def test_total_local_delivery_failure_unavailable(settings, monkeypatch):
    def fail(*args):
        raise URLError("internal address and diagnostic")

    monkeypatch.setattr(packages, "_fetch", fail)
    assert {row["health"] for row in packages.collect_packages(settings, now=NOW)} == {
        "unavailable"
    }


@pytest.mark.parametrize(
    "change,reason",
    [
        (
            lambda value: value.replace(b"Origin: Ubuntu", b"Origin: Attacker"),
            "metadata_identity_mismatch",
        ),
        (lambda value: value.replace(b"amd64", b"riscv"), "architecture_missing"),
        (lambda value: value.replace(b"universe", b"other"), "components_missing"),
        (
            lambda value: value + b"Date: Wed, 01 Jan 2025 00:00:00 GMT\n",
            "metadata_duplicate_field",
        ),
    ],
)
def test_authenticated_metadata_still_requires_scope(change, reason):
    with pytest.raises(packages.ProbeFailure, match=reason):
        packages._metadata(
            change(metadata("ubuntu", "noble-updates")),
            family="ubuntu",
            suite="noble-updates",
            now=NOW,
            max_age=86400,
        )


@pytest.mark.parametrize(
    "issued,expires,reason",
    [
        (NOW - 100, NOW, "metadata_expired"),
        (NOW + 601, NOW + 86400, "metadata_from_future"),
        (NOW - 86401, NOW + 86400, "metadata_stale"),
    ],
)
def test_freshness_failures(issued, expires, reason):
    with pytest.raises(packages.ProbeFailure, match=reason):
        packages._metadata(
            metadata("debian", "bookworm-security", issued=issued, expires=expires),
            family="debian",
            suite="bookworm-security",
            now=NOW,
            max_age=86400,
        )


def test_old_base_metadata_allowed_when_not_expired():
    packages._metadata(
        metadata("ubuntu", "jammy", issued=NOW - 1000 * 86400),
        family="ubuntu",
        suite="jammy",
        now=NOW,
        max_age=86400,
    )


@pytest.mark.parametrize("suite", ["bullseye-updates", "bullseye-security"])
def test_reviewed_retained_archive_accepts_only_exact_signed_revision(suite):
    value = metadata("debian", suite, issued=NOW - 500 * 86400, expires=None)
    expected = packages.RETAINED_INRELEASE_SHA256[suite]
    packages._metadata(
        value, family="debian", suite=suite, now=NOW, max_age=86400, signed_sha256=expected
    )
    for unreviewed in (None, "0" * 64):
        with pytest.raises(packages.ProbeFailure, match="retained_metadata_unreviewed"):
            packages._metadata(
                value,
                family="debian",
                suite=suite,
                now=NOW,
                max_age=86400,
                signed_sha256=unreviewed,
            )
    # A new date cannot silently bless a different frozen archive revision.
    with pytest.raises(packages.ProbeFailure, match="retained_metadata_unreviewed"):
        packages._metadata(
            metadata("debian", suite, expires=None),
            family="debian",
            suite=suite,
            now=NOW,
            max_age=86400,
            signed_sha256="0" * 64,
        )


@pytest.mark.parametrize(
    "family,suite",
    [
        ("debian", "bookworm-updates"),
        ("debian", "bookworm-security"),
        ("debian", "trixie-security"),
        ("ubuntu", "jammy-updates"),
        ("ubuntu", "noble-security"),
        ("ubuntu", "resolute-security"),
    ],
)
def test_other_suites_keep_age_limit_without_valid_until(family, suite):
    with pytest.raises(packages.ProbeFailure, match="metadata_stale"):
        packages._metadata(
            metadata(family, suite, issued=NOW - 15 * 86400, expires=None),
            family=family,
            suite=suite,
            now=NOW,
            max_age=14 * 86400,
            signed_sha256=packages.RETAINED_INRELEASE_SHA256["bullseye-security"],
        )


@pytest.mark.parametrize(
    "issued,expires,reason",
    [
        (NOW - 100, NOW, "metadata_expired"),
        (NOW - 15 * 86400, NOW + 86400, "metadata_stale"),
        (NOW + 601, None, "metadata_from_future"),
    ],
)
def test_retained_policy_never_overrides_expiry_or_date_checks(issued, expires, reason):
    with pytest.raises(packages.ProbeFailure, match=reason):
        packages._metadata(
            metadata("debian", "bullseye-security", issued=issued, expires=expires),
            family="debian",
            suite="bullseye-security",
            now=NOW,
            max_age=14 * 86400,
            signed_sha256=packages.RETAINED_INRELEASE_SHA256["bullseye-security"],
        )


def test_retained_policy_cannot_apply_before_support_ended():
    before = packages.DEBIAN11_RETAINED_FROM - 1
    with pytest.raises(packages.ProbeFailure, match="metadata_stale"):
        packages._metadata(
            metadata("debian", "bullseye-updates", issued=before - 15 * 86400, expires=None),
            family="debian",
            suite="bullseye-updates",
            now=before,
            max_age=14 * 86400,
            signed_sha256=packages.RETAINED_INRELEASE_SHA256["bullseye-updates"],
        )


@pytest.mark.parametrize(
    "change,reason",
    [
        (
            lambda value: value.replace(b"Origin: Debian", b"Origin: Other"),
            "metadata_identity_mismatch",
        ),
        (
            lambda value: value.replace(
                b"Codename: bullseye-security", b"Codename: bookworm-security"
            ),
            "metadata_identity_mismatch",
        ),
        (lambda value: value.replace(b"amd64", b"riscv64"), "architecture_missing"),
        (lambda value: value.replace(b"updates/contrib", b"updates/other"), "components_missing"),
        (lambda value: value + b"Valid-Until: invalid\n", "metadata_fields_invalid"),
    ],
)
def test_reviewed_digest_never_overrides_signed_scope_fields(change, reason):
    with pytest.raises(packages.ProbeFailure, match=reason):
        packages._metadata(
            change(metadata("debian", "bullseye-security", issued=NOW - 30 * 86400, expires=None)),
            family="debian",
            suite="bullseye-security",
            now=NOW,
            max_age=14 * 86400,
            signed_sha256=packages.RETAINED_INRELEASE_SHA256["bullseye-security"],
        )


def test_collector_hashes_the_verified_signed_archive_bytes(settings, healthy, monkeypatch):
    original_fetch = packages._fetch
    value = metadata("debian", "bullseye-security", issued=NOW - 30 * 86400, expires=None)
    monkeypatch.setattr(
        packages,
        "RETAINED_INRELEASE_SHA256",
        {"bullseye-security": packages.hashlib.sha256(value).hexdigest()},
    )

    def fetch(origin, route, suite, timeout):
        return (
            value if suite == "bullseye-security" else original_fetch(origin, route, suite, timeout)
        )

    monkeypatch.setattr(packages, "_fetch", fetch)

    def result():
        return next(
            row
            for row in packages.collect_packages(settings, now=NOW)
            if row["id"] == "debian-11-amd64"
        )

    assert result()["health"] == "available"
    assert "reviewed signed archive metadata" in result()["description"]
    value += b"\n"
    unreviewed = result()
    assert unreviewed["health"] == "degraded"
    assert unreviewed["checks"][-1]["reason"] == "retained_metadata_unreviewed"
    assert "new upstream revision requires verification" in unreviewed["description"]

    def invalid_signature(*args):
        raise packages.ProbeFailure("signature_invalid")

    monkeypatch.setattr(packages, "_verify", invalid_signature)
    assert result()["checks"][-1]["reason"] == "signature_invalid"


def test_gpgv_output_is_only_used_after_success(settings, monkeypatch):
    calls = []

    def gpgv(command, **kwargs):
        calls.append(command)
        Path(command[command.index("--output") + 1]).write_bytes(b"verified content")
        return SimpleNamespace(
            returncode=0,
            stdout=f"[GNUPG:] VALIDSIG {SIGNER} 2026-10-02 123 0 4 0 1 8 01 {SIGNER}\n".encode(),
        )

    monkeypatch.setattr(packages.subprocess, "run", gpgv)
    verified, signers = packages._verify(b"signed fixture", settings.keyrings["ubuntu"], settings)
    assert verified == b"verified content" and signers == [SIGNER]
    assert calls[0][0] == "/usr/bin/gpgv" and "--keyring" in calls[0]
    assert not Path(calls[0][-1]).exists()


@pytest.mark.parametrize(
    "returncode,status",
    [(1, b""), (0, b"[GNUPG:] BADSIG BAD untrusted\n"), (0, b"[GNUPG:] GOODSIG only\n")],
)
def test_gpgv_fail_closed(settings, monkeypatch, returncode, status):
    monkeypatch.setattr(
        packages.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=returncode, stdout=status),
    )
    with pytest.raises(packages.ProbeFailure, match="signature_invalid"):
        packages._verify(b"signed fixture", settings.keyrings["ubuntu"], settings)


@pytest.mark.parametrize(
    "origin",
    [
        "https://example.com",
        "http://localhost:8081",
        "http://127.0.0.1:8081/evil",
        "http://127.0.0.1:8081/?x=y",
        "http://user:secret@127.0.0.1:8081",
    ],
)
def test_probes_reject_nonlocal_or_ambiguous_destinations(origin):
    with pytest.raises(ValueError):
        packages.PackageSettings(local_origin=origin)


def test_verifier_failure_does_not_publish_raw_diagnostics(settings, healthy, monkeypatch):
    def fail(*args):
        raise subprocess.TimeoutExpired("private command", 20)

    monkeypatch.setattr(packages, "_verify", fail)
    result = packages.collect_packages(settings, now=NOW)
    assert {row["health"] for row in result} == {"unknown"}
    assert "private command" not in str(result)


@pytest.mark.parametrize(
    "unsafe",
    [None, "outside_target", "outside_link", "writable_target", "writable_parent", "nonroot_link"],
)
def test_only_root_managed_in_directory_keyring_alias_is_accepted(tmp_path, monkeypatch, unsafe):
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    target = trusted / "debian-archive-keyring.pgp"
    target.write_bytes(b"fixture keyring")
    alias = trusted / "debian-archive-keyring.gpg"
    alias.write_bytes(b"alias placeholder for portable stat mocks")
    monkeypatch.setattr(packages, "TRUSTED_KEYRING_DIRECTORY", trusted)
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == alias)
    original_resolve = Path.resolve
    monkeypatch.setattr(
        Path,
        "resolve",
        lambda self, **kwargs: (
            (tmp_path / "outside.pgp" if unsafe == "outside_target" else target)
            if self == alias
            else original_resolve(self, **kwargs)
        ),
    )
    original_lstat = Path.lstat
    monkeypatch.setattr(
        Path,
        "lstat",
        lambda self: (
            SimpleNamespace(st_uid=1000 if unsafe == "nonroot_link" else 0)
            if self == alias
            else original_lstat(self)
        ),
    )
    monkeypatch.setattr(
        packages,
        "_root_readonly",
        lambda path: (
            not (
                (unsafe == "writable_target" and path == target)
                or (unsafe == "writable_parent" and path == trusted)
            )
        ),
    )
    if unsafe == "outside_link":
        monkeypatch.setattr(packages, "TRUSTED_KEYRING_DIRECTORY", tmp_path / "elsewhere")
    if unsafe:
        with pytest.raises(packages.ProbeFailure, match="trusted_keyring_unavailable"):
            packages._trusted_keyring(alias)
    else:
        assert packages._trusted_keyring(alias) == target


@pytest.mark.parametrize(
    "mode,expected",
    [
        ("signed", None),
        ("redirect", HTTPError),
        ("html", packages.ProbeFailure),
        ("oversize", packages.ProbeFailure),
    ],
)
def test_real_loopback_transport_rejects_redirects_and_bad_bodies(mode, expected, monkeypatch):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            if mode == "redirect":
                self.send_response(302)
                self.send_header("Location", "/should-not-be-requested")
                self.end_headers()
                return
            body = b"-----BEGIN PGP SIGNED MESSAGE-----\nfixture"
            if mode == "html":
                body = b"<html>not signed</html>"
            elif mode == "oversize":
                body += b"x" * packages.MAX_METADATA_BYTES
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    try:
        origin = f"http://127.0.0.1:{server.server_port}"
        if expected:
            with pytest.raises(expected):
                packages._fetch(origin, "ubuntu", "noble", 2)
        else:
            assert packages._fetch(origin, "ubuntu", "noble", 2).startswith(
                b"-----BEGIN PGP SIGNED MESSAGE-----"
            )
        assert requests == ["/ubuntu/dists/noble/InRelease"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
