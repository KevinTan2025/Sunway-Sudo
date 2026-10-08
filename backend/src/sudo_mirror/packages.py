"""Probe reviewed local APT paths and verify their original signed metadata.

This proves the sampled metadata route, not that an entire archive is mirrored.
Call from a privileged/configured collector, never from an HTTP request handler.
"""

from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
import hashlib
import ipaddress
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

from .timestamps import timestamp
from .package_policy import DEBIAN11_RETAINED_FROM, RETAINED_INRELEASE_SHA256


RELEASES = (
    ("ubuntu", "22.04", "jammy"),
    ("ubuntu", "24.04", "noble"),
    ("ubuntu", "26.04", "resolute"),
    ("debian", "11", "bullseye"),
    ("debian", "12", "bookworm"),
    ("debian", "13", "trixie"),
)
MAX_METADATA_BYTES = 3 * 1024**2
TRUSTED_KEYRING_DIRECTORY = Path("/usr/share/keyrings")


def _root_readonly(path: Path) -> bool:
    info = path.stat()
    return info.st_uid == 0 and not info.st_mode & 0o022


def _trusted_keyring(keyring: Path) -> Path:
    """Allow Debian's package-managed .gpg -> .pgp alias, not arbitrary links."""
    try:
        if not keyring.is_file():
            raise ValueError
        resolved = keyring.resolve(strict=True)
        if keyring.is_symlink():
            directory = TRUSTED_KEYRING_DIRECTORY
            if (
                keyring.parent != directory
                or resolved.parent != directory
                or keyring.lstat().st_uid != 0
                or not all(_root_readonly(parent) for parent in (directory, *directory.parents))
                or not _root_readonly(resolved)
            ):
                raise ValueError
        return resolved
    except (OSError, ValueError):
        raise ProbeFailure("trusted_keyring_unavailable") from None


@dataclass(frozen=True)
class PackageSettings:
    keyrings: dict[str, Path] = field(
        default_factory=lambda: {
            "ubuntu": Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg"),
            "debian": Path("/usr/share/keyrings/debian-archive-keyring.gpg"),
        }
    )
    local_origin: str = "http://127.0.0.1:8081"
    public_base_url: str | None = None
    gpgv_binary: str = "/usr/bin/gpgv"
    timeout_seconds: int = 20
    max_volatile_age_seconds: int = 14 * 86400

    def __post_init__(self):
        origin = urlsplit(self.local_origin)
        try:
            local = ipaddress.ip_address(origin.hostname or "").is_loopback
            port = origin.port
        except ValueError:
            local, port = False, None
        if (
            origin.scheme != "http"
            or not local
            or not port
            or origin.username
            or origin.password
            or origin.path not in ("", "/")
            or origin.query
            or origin.fragment
        ):
            raise ValueError("APT probes require an explicit HTTP loopback origin and port")
        if set(self.keyrings) != {"ubuntu", "debian"}:
            raise ValueError("Both distribution archive keyrings are required")
        if not 1 <= self.timeout_seconds <= 60 or self.max_volatile_age_seconds < 3600:
            raise ValueError("Invalid APT probe time bounds")
        if self.public_base_url is not None:
            public = urlsplit(self.public_base_url)
            if (
                public.scheme != "https"
                or not public.hostname
                or public.username
                or public.password
                or public.path not in ("", "/")
                or public.query
                or public.fragment
            ):
                raise ValueError("Public package URL must be a plain HTTPS origin")


class ProbeFailure(Exception):
    """Only controlled reason codes cross the collector boundary."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def _fetch(origin: str, route: str, suite: str, timeout: int) -> bytes:
    request = Request(
        f"{origin.rstrip('/')}/{route}/dists/{suite}/InRelease",
        headers={"Accept": "text/plain", "User-Agent": "SUDO-APT-health/1"},
    )
    # Do not inherit HTTP_PROXY, follow redirects, send credentials or contact upstream directly.
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        data = response.read(MAX_METADATA_BYTES + 1)
        if response.status != 200 or len(data) > MAX_METADATA_BYTES:
            raise ProbeFailure("invalid_metadata_response")
        if not data.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"):
            raise ProbeFailure("metadata_not_clearsigned")
        return data


def _verify(data: bytes, keyring: Path, settings: PackageSettings) -> tuple[bytes, list[str]]:
    keyring = _trusted_keyring(keyring)
    with tempfile.TemporaryDirectory(prefix="sudo-apt-check-") as temporary:
        directory = Path(temporary)
        signed, verified = directory / "InRelease", directory / "Release"
        signed.write_bytes(data)
        result = subprocess.run(
            [
                settings.gpgv_binary,
                "--homedir",
                temporary,
                "--status-fd",
                "1",
                "--keyring",
                str(keyring.resolve()),
                "--output",
                str(verified),
                str(signed),
            ],
            capture_output=True,
            timeout=settings.timeout_seconds,
            check=False,
        )
        lines = result.stdout.decode("ascii", errors="replace").splitlines()
        rejected = {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY", "FAILURE"}
        signers = []
        for line in lines:
            parts = line.split()
            if len(parts) < 2 or parts[0] != "[GNUPG:]":
                continue
            if parts[1] in rejected:
                raise ProbeFailure("signature_invalid")
            if len(parts) >= 11 and parts[1] == "VALIDSIG" and parts[9] in {"8", "9", "10", "11"}:
                signer = parts[11] if len(parts) >= 12 else parts[2]
                if re.fullmatch(r"[A-F0-9]{40,64}", signer):
                    signers.append(signer)
        if result.returncode != 0 or not signers or not verified.is_file():
            raise ProbeFailure("signature_invalid")
        return verified.read_bytes(), sorted(set(signers))


def _metadata(
    verified: bytes,
    *,
    family: str,
    suite: str,
    now: float,
    max_age: int,
    signed_sha256: str | None = None,
) -> None:
    try:
        text = verified.decode("utf-8")
        fields = {}
        for line in text.splitlines():
            if line and not line[0].isspace() and ":" in line:
                key, value = line.split(":", 1)
                if key in fields:
                    raise ProbeFailure("metadata_duplicate_field")
                fields[key] = value.strip()
        expected_codename = suite.split("-", 1)[0] if family == "ubuntu" else suite
        if (
            fields.get("Origin") != family.title()
            or fields.get("Codename") != expected_codename
            or (family == "ubuntu" and fields.get("Suite") != suite)
        ):
            raise ProbeFailure("metadata_identity_mismatch")
        if "amd64" not in fields.get("Architectures", "").split():
            raise ProbeFailure("architecture_missing")
        components = (
            {"main", "restricted", "universe", "multiverse"}
            if family == "ubuntu"
            else {"main", "contrib", "non-free"}
        )
        if family == "debian" and not suite.startswith("bullseye"):
            components.add("non-free-firmware")
        advertised = fields.get("Components", "").split()
        if family == "debian" and suite.endswith("-security"):
            advertised = [value.removeprefix("updates/") for value in advertised]
        if not components.issubset(advertised):
            raise ProbeFailure("components_missing")

        def date(name):
            value = parsedate_to_datetime(fields[name])
            if value.tzinfo is None:
                raise ValueError("Timezone required")
            return value.timestamp()

        issued = date("Date")
        if issued > now + 600:
            raise ProbeFailure("metadata_from_future")
        if "Valid-Until" in fields and date("Valid-Until") <= now:
            raise ProbeFailure("metadata_expired")
        if (
            family == "debian"
            and suite in RETAINED_INRELEASE_SHA256
            and now >= DEBIAN11_RETAINED_FROM
            and "Valid-Until" not in fields
        ):
            if signed_sha256 != RETAINED_INRELEASE_SHA256[suite]:
                raise ProbeFailure("retained_metadata_unreviewed")
            return
        # Base release metadata can legitimately be years old. Moving suites cannot.
        if suite.endswith(("-updates", "-security")) and now - issued > max_age:
            raise ProbeFailure("metadata_stale")
    except (ValueError, KeyError, OverflowError, UnicodeError):
        raise ProbeFailure("metadata_fields_invalid") from None


def collect_packages(settings: PackageSettings, *, now: float | None = None) -> list[dict]:
    stamp = timestamp(now)
    observations = []
    for family, version, codename in RELEASES:
        checks = []
        keyring = Path(settings.keyrings[family])
        for route, suite in (
            (family, codename),
            (family, codename + "-updates"),
            (family + "-security", codename + "-security"),
        ):
            check = {
                "suite": suite,
                "state": "unknown",
                "reason": None,
                "signature_verified": False,
                "signer_fingerprints": [],
                "metadata_sha256": None,
            }
            try:
                _trusted_keyring(keyring)
                data = _fetch(settings.local_origin, route, suite, settings.timeout_seconds)
                verified, signers = _verify(data, keyring, settings)
                check.update(
                    signature_verified=True,
                    signer_fingerprints=signers,
                    metadata_sha256=hashlib.sha256(data).hexdigest(),
                )
                _metadata(
                    verified,
                    family=family,
                    suite=suite,
                    now=stamp,
                    max_age=settings.max_volatile_age_seconds,
                    signed_sha256=check["metadata_sha256"],
                )
                check["state"] = "available"
            except HTTPError as error:
                check.update(state="unavailable", reason=f"http_{error.code}")
            except (URLError, TimeoutError, ConnectionError):
                check.update(state="unavailable", reason="local_route_unreachable")
            except ProbeFailure as error:
                reason = str(error)
                check.update(
                    state="unknown" if reason == "trusted_keyring_unavailable" else "degraded",
                    reason=reason,
                )
            except (OSError, subprocess.TimeoutExpired):
                check.update(state="unknown", reason="verification_unavailable")
            checks.append(check)
        states = {check["state"] for check in checks}
        health = (
            "available"
            if states == {"available"}
            else "unavailable"
            if states == {"unavailable"}
            else "unknown"
            if states == {"unknown"}
            else "degraded"
        )
        descriptions = {
            "available": "Base, updates and security InRelease routes responded with trusted, valid metadata. Archive contents are cached on demand.",
            "unavailable": "The sampled local APT metadata routes could not be reached successfully.",
            "degraded": "One or more APT metadata routes failed signature, freshness, identity or reachability checks.",
            "unknown": "APT metadata verification is not available; package health is unknown.",
        }
        description = descriptions[health]
        if any(check["reason"] == "retained_metadata_unreviewed" for check in checks):
            description = (
                "Retained archive metadata differs from its reviewed signed version; "
                "the new upstream revision requires verification before it is reported healthy."
            )
        elif health == "available" and any(
            check["suite"] in RETAINED_INRELEASE_SHA256
            and check["metadata_sha256"] == RETAINED_INRELEASE_SHA256[check["suite"]]
            for check in checks
        ):
            description = (
                "Base metadata and reviewed signed archive metadata are available. "
                "Archive contents are cached on demand."
            )
        observations.append(
            {
                "id": f"{family}-{version}-amd64",
                "health": health,
                "last_check": stamp,
                "description": description,
                "checks": checks,
                "provenance": "runtime",
                "base_url": f"{settings.public_base_url.rstrip('/')}/{family}/"
                if settings.public_base_url
                else None,
            }
        )
    return observations
