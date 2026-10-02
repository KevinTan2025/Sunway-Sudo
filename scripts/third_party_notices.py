"""Preserve installed frontend notices and wheel license texts in each release."""

from __future__ import annotations

import argparse
from email.parser import BytesParser
import json
from pathlib import Path
import re
import zipfile

LIMIT = 1024 * 1024


def bounded_text(path: Path) -> str:
    if path.stat().st_size > LIMIT:
        raise ValueError("License input exceeds limit")
    return path.read_text(encoding="utf-8")


def frontend_notices(inventory: Path, modules: Path) -> list[dict]:
    data = json.loads(bounded_text(inventory))
    root = modules.resolve(strict=True)
    result = {}
    for group in data.values():
        for package in group:
            for location in package["paths"]:
                folder = Path(location).resolve(strict=True)
                if not folder.is_relative_to(root):
                    raise ValueError("Frontend license path escapes installed modules")
                metadata = json.loads(bounded_text(folder / "package.json"))
                if (
                    metadata["name"] != package["name"]
                    or metadata["version"] not in package["versions"]
                ):
                    raise ValueError("Frontend license inventory does not match installed package")
                files = {}
                for path in sorted(folder.iterdir()):
                    if (
                        re.fullmatch(r"(licen[cs]e|copying|notice)([._-].*)?", path.name, re.I)
                        and path.is_file()
                    ):
                        if not path.resolve().is_relative_to(folder):
                            raise ValueError("Frontend license link escapes package")
                        files[path.name] = bounded_text(path)
                if not files or package["license"].upper() in ("UNKNOWN", "UNLICENSED"):
                    raise ValueError("Frontend dependency needs a license review")
                name, version = metadata["name"], metadata["version"]
                row = {
                    "ecosystem": "npm",
                    "name": name,
                    "version": version,
                    "declared_license": package["license"],
                    "files": files,
                }
                key = (name, version)
                if key in result and result[key] != row:
                    raise ValueError("Installed package copies disagree on license material")
                result[key] = row
    if not result:
        raise ValueError("Frontend dependency inventory is empty")
    return list(result.values())


def wheel_notices(wheels: Path) -> list[dict]:
    result = []
    for path in sorted(wheels.glob("*.whl")):
        with zipfile.ZipFile(path) as archive:
            metadata_files = [
                item
                for item in archive.infolist()
                if re.fullmatch(r"[^/]+\.dist-info/METADATA", item.filename)
            ]
            if len(metadata_files) != 1 or metadata_files[0].file_size > LIMIT:
                raise ValueError("Wheel metadata is missing or exceeds bounds")
            metadata = BytesParser().parsebytes(archive.read(metadata_files[0]))
            name, version = metadata["Name"], metadata["Version"]
            if name.lower().replace("_", "-") == "sudo-mirror":
                continue
            prefix = metadata_files[0].filename.rsplit("/", 1)[0] + "/"
            files = {}
            for item in archive.infolist():
                if item.is_dir() or not item.filename.startswith(prefix):
                    continue
                relative = item.filename[len(prefix) :]
                if relative.startswith("licenses/") or re.fullmatch(
                    r"(licen[cs]e|copying|notice)([._-].*)?", relative, re.I
                ):
                    if item.file_size > LIMIT or ".." in Path(relative).parts:
                        raise ValueError("Wheel license exceeds bounds")
                    files[relative] = archive.read(item).decode("utf-8")
            if not files:
                raise ValueError(f"Wheel dependency needs a license review: {name}")
            result.append(
                {
                    "ecosystem": "pypi",
                    "name": name,
                    "version": version,
                    "declared_license": metadata.get("License-Expression")
                    or metadata.get("License")
                    or "See bundled text",
                    "files": files,
                }
            )
    if not result:
        raise ValueError("Wheel dependency inventory is empty")
    return result


def generate(inventory: Path, modules: Path, wheels: Path, output: Path) -> None:
    entries = frontend_notices(inventory, modules) + wheel_notices(wheels)
    entries.sort(key=lambda row: (row["ecosystem"], row["name"], row["version"]))
    sections = [
        "SUDO dependency notices\n\n"
        "This inventory covers the installed frontend production dependency graph (including build-time peers) "
        "and third-party Python wheels shipped in this application release. Inclusion does not imply "
        "that all frontend dependency code is bundled. Original license texts follow unchanged.\n\n"
        "Operating-system packages and externally mirrored distribution images are separate upstream "
        "distributions with their own accompanying license material. This file does not assign a license "
        "to the SUDO project's original source code.\n"
    ]
    for entry in entries:
        sections.append(
            f"\n{'=' * 72}\n{entry['ecosystem']}: {entry['name']} {entry['version']}\nDeclared license: {entry['declared_license']}\n"
        )
        for name, text in sorted(entry["files"].items()):
            sections.append(f"\n--- {name} ---\n{text}")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(sections) + "\n", encoding="utf-8", newline="\n")
    print(
        json.dumps(
            {
                "frontend_dependencies": sum(row["ecosystem"] == "npm" for row in entries),
                "python_dependencies": sum(row["ecosystem"] == "pypi" for row in entries),
                "notice_bytes": output.stat().st_size,
            }
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--modules", type=Path, default=Path("frontend/node_modules"))
    parser.add_argument("--wheels", type=Path, default=Path("artifacts/wheels"))
    parser.add_argument(
        "--output", type=Path, default=Path("frontend/dist/third-party-notices.txt")
    )
    args = parser.parse_args()
    generate(args.inventory, args.modules, args.wheels, args.output)
