#!/usr/bin/env python3
"""Probe only the reviewed official APT metadata endpoints; never disable TLS."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import urllib.request

BASES = {
    "ubuntu": "https://archive.ubuntu.com/ubuntu",
    "ubuntu-security": "https://security.ubuntu.com/ubuntu",
    "debian": "https://deb.debian.org/debian",
    "debian-security": "https://security.debian.org/debian-security",
}
RELEASES = {"ubuntu": ("jammy", "noble", "resolute"), "debian": ("bullseye", "bookworm", "trixie")}
LIMIT = 3 * 1024**2


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def endpoints():
    for family, releases in RELEASES.items():
        for release in releases:
            yield family, release
            yield family, release + "-updates"
            yield family + "-security", release + "-security"


def inspect(item, keyrings: Path | None = None):
    route, suite = item
    url = f"{BASES[route]}/dists/{suite}/InRelease"
    result = {
        "route": route,
        "suite": suite,
        "url": url,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "signature_verified": False,
    }
    try:
        opener = urllib.request.build_opener(NoRedirect())
        with opener.open(url, timeout=20) as response:
            data = response.read(LIMIT + 1)
            if response.status != 200 or len(data) > LIMIT:
                raise ValueError("unexpected response or oversized metadata")
            if not data.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"):
                raise ValueError("InRelease is not clearsigned metadata")
            result.update(
                status=response.status, bytes=len(data), sha256=hashlib.sha256(data).hexdigest()
            )
        fields = ("Suite:", "Codename:", "Date:", "Valid-Until:", "Architectures:")
        result["fields"] = {
            line.split(":", 1)[0]: line.split(":", 1)[1].strip()
            for line in data.decode("utf-8").splitlines()
            if line.startswith(fields)
        }
        if keyrings is not None:
            family = "ubuntu" if route.startswith("ubuntu") else "debian"
            keyring = keyrings.resolve() / f"{family}-archive-keyring.gpg"
            if not keyring.is_file():
                raise ValueError(f"packaged public keyring is missing: {keyring}")
            with tempfile.TemporaryDirectory(prefix="sudo-apt-signature-") as temporary:
                manifest = Path(temporary) / "InRelease"
                manifest.write_bytes(data)
                check = subprocess.run(
                    [
                        "gpgv",
                        "--homedir",
                        temporary,
                        "--status-fd",
                        "1",
                        "--keyring",
                        str(keyring),
                        str(manifest),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                fingerprints = [
                    line.split()[2]
                    for line in check.stdout.splitlines()
                    if line.startswith("[GNUPG:] VALIDSIG ")
                ]
                if check.returncode or not fingerprints:
                    raise ValueError("gpgv did not verify official metadata")
                result.update(
                    signature_verified=True,
                    signer_fingerprints=fingerprints,
                    keyring=str(keyring),
                    keyring_sha256=hashlib.sha256(keyring.read_bytes()).hexdigest(),
                )
    except Exception as error:
        result["error"] = type(error).__name__ + ": " + str(error)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--keyring-directory",
        type=Path,
        help="Verify with packaged public Ubuntu/Debian archive keyrings, e.g. /usr/share/keyrings",
    )
    args = parser.parse_args()
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda item: inspect(item, args.keyring_directory), endpoints()))
    print(json.dumps({"probe": "official-apt-metadata", "results": results}, indent=2))
    return int(any("error" in result for result in results))


if __name__ == "__main__":
    raise SystemExit(main())
