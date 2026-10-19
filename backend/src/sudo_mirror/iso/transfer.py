"""One bounded ISO transfer, with rsync first and reviewed HTTPS fallback."""

import argparse
import json
import math
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .config import MAX_TRANSFER_BYTES, IsoSettings
from .sources import approved_url
from .trust import IntegrityError

# Only transport failures qualify. Missing/invalid content, unsupported options,
# filesystem failures and partial-transfer errors cannot silently switch source.
NETWORK_FAILURES = {10, 12, 30, 35}
CONNECT_TIMEOUT = 15
IO_TIMEOUT = 60


class TransferFailure(RuntimeError):
    pass


def rsync_source(settings: IsoSettings, candidate: dict) -> str | None:
    """Derive an exact object from the reviewed HTTPS discovery identity."""
    filename = candidate["filename"]
    if settings.fixture:
        source = settings.fixture_rsync_sources.get(candidate["release_id"])
        if source is not None and urlsplit(source).path.rsplit("/", 1)[-1] != filename:
            raise IntegrityError("Fixture rsync object does not match the selected image")
        return source
    distribution, version, variant = (
        candidate["distribution"],
        candidate["version"],
        candidate["variant"],
    )
    manifest = urlsplit(approved_url(candidate["manifest_url"]))
    source = urlsplit(approved_url(candidate["source_url"]))
    if distribution == "Ubuntu":
        flavor = (
            "desktop" if variant == "desktop" else "live-server" if variant == "server" else None
        )
        if (
            version not in {"22.04", "24.04", "26.04"}
            or flavor is None
            or not re.fullmatch(
                rf"ubuntu-{re.escape(version)}(?:\.[0-9]+)*-{flavor}-amd64\.iso", filename
            )
            or manifest.hostname != "releases.ubuntu.com"
            or manifest.path != f"/{version}/SHA256SUMS"
            or source.hostname != "releases.ubuntu.com"
            or source.path != f"/{version}/{filename}"
        ):
            raise IntegrityError("Ubuntu transfer identity does not match reviewed discovery")
        return f"rsync://rsync.releases.ubuntu.com/releases/{version}/{filename}"
    if distribution == "Debian" and version in {"11", "12", "13"} and variant == "dvd-1":
        selected = re.fullmatch(rf"debian-({version}(?:\.[0-9]+)+)-amd64-DVD-1\.iso", filename)
        if not selected or manifest.hostname != "cdimage.debian.org":
            raise IntegrityError("Debian transfer identity does not match reviewed discovery")
        directory = f"{selected[1]}/amd64/iso-dvd/"
        prefixes = ("/debian-cd/", "/cdimage/archive/")
        prefix = next((x for x in prefixes if manifest.path == x + directory + "SHA256SUMS"), None)
        if (
            prefix is None
            or source.hostname not in {"cdimage.debian.org", "gemmei.ftp.acc.umu.se"}
            or source.path != prefix + directory + filename
        ):
            raise IntegrityError("Debian object does not match the signed manifest directory")
        return "rsync://cdimage.debian.org" + prefix + directory + filename
    raise IntegrityError("Unsupported distribution transfer identity")


@dataclass(frozen=True)
class TransferPlan:
    filename: str
    declared_bytes: int
    max_iso_bytes: int
    https_url: str
    rsync_url: str | None
    fixture: bool
    curl_binary: str
    rsync_binary: str
    timeout_seconds: int

    def validate(self) -> None:
        if (
            not isinstance(self.filename, str)
            or not re.fullmatch(r"[A-Za-z0-9_.-]+\.iso", self.filename)
            or self.filename.startswith(".")
            or type(self.declared_bytes) is not int
            or type(self.max_iso_bytes) is not int
            or not 0 < self.declared_bytes <= self.max_iso_bytes <= MAX_TRANSFER_BYTES
            or type(self.timeout_seconds) is not int
            or self.timeout_seconds < 10
            or type(self.fixture) is not bool
            or any(
                not isinstance(x, str) or not Path(x).is_absolute()
                for x in (self.curl_binary, self.rsync_binary)
            )
        ):
            raise IntegrityError("Invalid bounded transfer plan")
        approved_url(self.https_url, fixture=self.fixture)
        if urlsplit(self.https_url).path.rsplit("/", 1)[-1] != self.filename:
            raise IntegrityError("HTTPS object does not match the selected ISO filename")
        if not self.fixture and self.rsync_url is None:
            raise IntegrityError("Upstream transfers require the reviewed rsync source")
        if self.rsync_url is not None:
            parts = urlsplit(self.rsync_url)
            if (
                parts.scheme != "rsync"
                or parts.username
                or parts.password
                or parts.query
                or parts.fragment
                or "\\" in self.rsync_url
                or "%" in self.rsync_url
                or parts.path.rsplit("/", 1)[-1] != self.filename
                or any(x in (".", "..") for x in parts.path.split("/"))
                or self.fixture
                and parts.hostname != "127.0.0.1"
                or self.fixture
                and parts.port is not None
                and not 1 <= parts.port <= 65535
                or not self.fixture
                and (
                    parts.hostname not in {"rsync.releases.ubuntu.com", "cdimage.debian.org"}
                    or parts.port not in (None, 873)
                )
            ):
                raise IntegrityError("Unapproved rsync object")
            if self.fixture:
                if not re.fullmatch(r"/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+\.iso", parts.path):
                    raise IntegrityError("Unapproved fixture rsync object")
            elif parts.hostname == "rsync.releases.ubuntu.com":
                expected = re.fullmatch(r"/releases/(22\.04|24\.04|26\.04)/([^/]+)", parts.path)
                if (
                    not expected
                    or not re.fullmatch(
                        rf"ubuntu-{re.escape(expected[1])}(?:\.[0-9]+)*-(?:desktop|live-server)-amd64\.iso",
                        self.filename,
                    )
                    or self.https_url
                    != f"https://releases.ubuntu.com/{expected[1]}/{self.filename}"
                ):
                    raise IntegrityError("Unapproved Ubuntu rsync object")
            else:
                expected = re.fullmatch(
                    r"/(debian-cd|cdimage/archive)/((?:11|12|13)(?:\.[0-9]+)+)/amd64/iso-dvd/([^/]+)",
                    parts.path,
                )
                if (
                    not expected
                    or self.filename != f"debian-{expected[2]}-amd64-DVD-1.iso"
                    or urlsplit(self.https_url).hostname
                    not in {"cdimage.debian.org", "gemmei.ftp.acc.umu.se"}
                    or urlsplit(self.https_url).path != parts.path
                ):
                    raise IntegrityError("Unapproved Debian rsync object")


def build_plan(settings: IsoSettings, candidate: dict) -> TransferPlan:
    plan = TransferPlan(
        filename=candidate["filename"],
        declared_bytes=candidate["declared_bytes"],
        max_iso_bytes=settings.max_iso_bytes,
        https_url=candidate["source_url"],
        rsync_url=rsync_source(settings, candidate),
        fixture=settings.fixture,
        curl_binary=settings.curl_binary,
        rsync_binary=settings.rsync_binary,
        timeout_seconds=settings.timeout_seconds,
    )
    plan.validate()
    return plan


def command(plan: TransferPlan, method: str, remaining: int) -> list[str]:
    if method == "rsync":
        return [
            plan.rsync_binary,
            "--times",
            "--copy-links",
            "--partial",
            "--inplace",
            "--block-size=8192",
            f"--contimeout={min(CONNECT_TIMEOUT, remaining)}",
            f"--timeout={min(IO_TIMEOUT, remaining)}",
            f"--max-size={plan.declared_bytes}",
            "--",
            plan.rsync_url,
            plan.filename,
        ]
    return [
        plan.curl_binary,
        "--fail",
        "--silent",
        "--show-error",
        "--retry",
        "0",
        "--proto",
        "=http" if plan.fixture else "=https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        str(min(CONNECT_TIMEOUT, remaining)),
        "--max-time",
        str(remaining),
        "--max-filesize",
        str(plan.declared_bytes),
        "--output",
        plan.filename,
        "--url",
        plan.https_url,
    ]


def execute(plan: TransferPlan) -> dict:
    plan.validate()
    if Path(plan.filename).exists() or Path(plan.filename).is_symlink():
        raise TransferFailure("transfer_target_not_empty")
    deadline = time.monotonic() + plan.timeout_seconds
    fallback = None
    methods = ("rsync", "https") if plan.rsync_url is not None else ("https",)
    for method in methods:
        remaining = math.floor(deadline - time.monotonic())
        if remaining < 1:
            raise TransferFailure("transfer_deadline_exceeded")
        try:
            outcome = subprocess.run(
                command(plan, method, remaining),
                stdin=subprocess.DEVNULL,
                timeout=remaining,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise TransferFailure("transfer_deadline_exceeded") from None
        except OSError:
            raise TransferFailure("transfer_tool_unavailable") from None
        if outcome.returncode == 0:
            target = Path(plan.filename)
            if (
                not target.is_file()
                or target.is_symlink()
                or target.stat().st_size != plan.declared_bytes
            ):
                raise TransferFailure("transfer_size_invalid")
            return {
                "method": method,
                "fallback_reason": None if fallback is None else "rsync_network_failure",
                "rsync_exit_code": fallback,
                "bytes": plan.declared_bytes,
            }
        if method != "rsync" or outcome.returncode not in NETWORK_FAILURES:
            raise TransferFailure("transfer_failed")
        fallback = outcome.returncode
        target = Path(plan.filename)
        if target.exists() or target.is_symlink():
            if target.is_symlink() or not target.is_file():
                raise TransferFailure("transfer_partial_invalid")
            target.unlink()
    raise TransferFailure("transfer_failed")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    args = parser.parse_args()
    try:
        if (
            args.plan.is_symlink()
            or not args.plan.is_file()
            or args.plan.stat().st_size > 16384
            or Path.cwd().resolve() != (args.plan.parent / "content").resolve()
        ):
            raise TransferFailure("transfer_plan_invalid")
        plan = TransferPlan(**json.loads(args.plan.read_text(encoding="utf-8")))
        result = execute(plan)
        descriptor = os.open(
            args.plan.parent / "transfer-result.json",
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as target:
            json.dump(result, target)
        return 0
    except (TransferFailure, IntegrityError, OSError, ValueError, TypeError):
        print("Bounded ISO transfer failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
