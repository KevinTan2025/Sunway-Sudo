"""Fetch the reviewed Linux test executor and verify it before extraction."""

import argparse
import hashlib
import io
from pathlib import Path, PurePosixPath
import tarfile
import urllib.request

URL = "https://github.com/tuna/tunasync/releases/download/v0.10.0/tunasync-v0.10.0-linux-amd64-bin.tar.gz"
SHA256 = "a0fd99e18b9b04c1b30e610d24915ab3a1d5cfdb669358659a7719815e651411"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with urllib.request.urlopen(URL, timeout=60) as response:
        content = response.read(40_000_001)
    if len(content) > 40_000_000 or hashlib.sha256(content).hexdigest() != SHA256:
        raise ValueError("Pinned tunasync archive verification failed")
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
        matches = [
            entry
            for entry in archive.getmembers()
            if entry.isfile() and PurePosixPath(entry.name).name == "tunasync"
        ]
        if len(matches) != 1 or matches[0].size > 80_000_000:
            raise ValueError("Unexpected pinned archive contents")
        with args.output.open("xb") as output:
            output.write(archive.extractfile(matches[0]).read())
    args.output.chmod(0o700)


if __name__ == "__main__":
    main()
