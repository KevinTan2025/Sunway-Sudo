"""Package the built UI and Python wheels with a reproducible content manifest."""

from __future__ import annotations

import argparse
import hashlib
import gzip
import json
import re
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build(output: Path, wheels: Path, commit: str, version: str, run_id: int) -> Path:
    if type(run_id) is not int or run_id < 0:
        raise ValueError("run_id must be a nonnegative integer")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("commit must be a complete Git SHA")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,79}", version):
        raise ValueError("invalid version")
    files: dict[str, Path] = {}
    for folder, prefix in [(ROOT / "frontend" / "dist", "frontend"), (wheels, "wheels")]:
        if not folder.is_dir():
            raise ValueError(f"missing build directory: {folder}")
        for path in sorted(folder.rglob("*")):
            if path.is_symlink():
                raise ValueError("release inputs cannot contain symbolic links")
            if path.is_file():
                files[prefix + "/" + path.relative_to(folder).as_posix()] = path
    if "frontend/index.html" not in files or not any(name.endswith(".whl") for name in files):
        raise ValueError("build must contain the frontend and Python wheels")
    applications = [name for name in files if re.fullmatch(r"wheels/sudo_mirror-[^/]+\.whl", name)]
    if len(applications) != 1:
        raise ValueError("build must contain exactly one local sudo-mirror application wheel")
    if (
        "frontend/third-party-notices.txt" not in files
        or not files["frontend/third-party-notices.txt"].stat().st_size
    ):
        raise ValueError("build must preserve generated third-party notices")
    lock = ROOT / "backend" / "requirements.txt"
    files["requirements.txt"] = lock
    manifest = {
        "format": 1,
        "commit": commit,
        "version": version,
        "run_id": run_id,
        "files": {
            name: {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bytes": path.stat().st_size,
            }
            for name, path in sorted(files.items())
        },
    }
    output.mkdir(parents=True, exist_ok=True)
    manifest_file = output / "manifest.json"
    manifest_file.write_text(
        json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    files["manifest.json"] = manifest_file
    target = output / f"sudo-{commit}.tar.gz"
    with (
        target.open("wb") as raw,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped,
    ):
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, path in sorted(files.items()):
                info = archive.gettarinfo(str(path), arcname=name)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = 0
                info.mode = 0o644
                with path.open("rb") as content:
                    archive.addfile(info, content)
    with target.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    (output / (target.name + ".sha256")).write_text(f"{digest}  {target.name}\n", encoding="utf-8")
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts")
    parser.add_argument("--wheels", type=Path, default=ROOT / "artifacts" / "wheels")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--run-id", type=int, default=0)
    args = parser.parse_args()
    print(build(args.output, args.wheels, args.commit, args.version, args.run_id))
