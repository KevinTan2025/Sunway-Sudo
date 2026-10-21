"""Preserve installed frontend notices and wheel license texts in each release."""

from __future__ import annotations

import argparse
import json
import platform
import re
import sqlite3
import subprocess
import sys
import zipfile
from datetime import UTC, datetime
from email.parser import BytesParser
from hashlib import sha256
from pathlib import Path

LIMIT = 1024 * 1024
DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
VENDORED = Path(__file__).resolve().parents[1] / "frontend" / "src" / "assets" / "vendor"
ACNG_VERSION = "3.7.5-1+sudo1"
ACNG_PATCH = "apt-cacher-ng-free-upstream-tls.patch"


def runtime_components(deploy: Path = DEPLOY) -> list[dict]:
    """Describe deployment dependencies without guessing the target's installed versions."""
    iso = bounded_text(deploy / "install-iso-tools.sh")
    monitoring = bounded_text(deploy / "observability-bootstrap.sh")
    versions = set(re.findall(r"tunasync/releases/download/v([0-9.]+)/", iso))
    grafana = re.findall(r"^grafana_version=([0-9.]+)$", monitoring, re.MULTILINE)
    checksum = re.findall(r"printf '%s  %s\\n' ([0-9a-f]{64}) ", iso)
    cache = bounded_text(deploy / "build-apt-cacher-ng.sh")
    cache_version = re.findall(r"^version=(\S+)$", cache, re.MULTILINE)
    cache_patch = sha256(bounded_text(deploy / ACNG_PATCH).encode()).hexdigest()
    if (
        versions != {"0.10.0"}
        or grafana != ["13.2.3"]
        or len(checksum) != 1
        or cache_version != [ACNG_VERSION]
        or f"printf '%s  %s\\n' {cache_patch} " not in cache
    ):
        raise ValueError("Runtime version pins changed; review upstream licensing and provenance")

    # Debian's installed copyright files also cover bundled contributions and
    # distribution patches. Links identify upstream material, not a claim that
    # a current upstream release is the version deployed on a particular host.
    definitions = [
        (
            "Nginx",
            "Public HTTPS, protected download routes and API reverse proxy",
            "nginx",
            "https://nginx.org/",
            "BSD-2-Clause",
            "https://nginx.org/LICENSE",
        ),
        (
            "POSIX ACL utilities",
            "Named-user directory traversal ACLs for Nginx log reopening",
            "acl",
            "https://savannah.nongnu.org/projects/acl/",
            "GPL-2.0-or-later; libacl and specified helper sources (including tools/setfacl.c): LGPL-2.1-or-later",
            "https://sources.debian.org/src/acl/2.3.2-2/debian/copyright/; installed /usr/share/doc/acl/copyright",
        ),
        (
            "Apt-Cacher NG",
            "Approved-origin, on-demand binary package cache",
            "apt-cacher-ng",
            "https://www.unix-ag.uni-kl.de/~bloch/acng/",
            "BSD-4-Clause; additional MIT, curl and public-domain contributions",
            "https://deb.debian.org/debian/pool/main/a/apt-cacher-ng/apt-cacher-ng_3.7.5-1.debian.tar.xz (debian/copyright)",
        ),
        (
            "Prometheus",
            "Private metrics scraping and bounded time-series retention",
            "prometheus",
            "https://prometheus.io/",
            "Apache-2.0",
            "https://github.com/prometheus/prometheus/blob/main/LICENSE",
        ),
        (
            "Prometheus Node Exporter",
            "Private host CPU, RAM, filesystem and network counters",
            "prometheus-node-exporter",
            "https://github.com/prometheus/node_exporter",
            "Apache-2.0",
            "https://github.com/prometheus/node_exporter/blob/master/LICENSE",
        ),
        (
            "rsync",
            "Exact selected ISO transfer through the controlled tunasync adapter",
            "rsync",
            "https://rsync.samba.org/",
            "GPL-3.0-or-later; see upstream exceptions and installed package material",
            "https://github.com/RsyncProject/rsync/blob/master/COPYING",
        ),
        (
            "WireGuard tools",
            "Private management tunnel configuration using wg and wg-quick",
            "wireguard-tools",
            "https://www.wireguard.com/",
            "wg-quick: GPL-2.0; wg sources: GPL-2.0 OR MIT",
            "https://git.zx2c4.com/wireguard-tools/tree/COPYING; https://git.zx2c4.com/wireguard-tools/tree/src/wg-quick/linux.bash",
        ),
        (
            "OpenSSH",
            "Separate management and forced-command deployment access",
            "openssh-server",
            "https://www.openssh.com/",
            "BSD and other permissive terms by file",
            "https://github.com/openssh/openssh-portable/blob/master/LICENCE; installed /usr/share/doc/openssh-server/copyright",
        ),
        (
            "GnuPG gpgv",
            "Verification of approved upstream checksum manifest signatures",
            "gpgv",
            "https://gnupg.org/",
            "GPL-3.0-or-later",
            "https://www.gnupg.org/faq/HACKING.html; installed /usr/share/doc/gpgv/copyright",
        ),
        (
            "curl",
            "Bounded reviewed HTTPS transfer fallback and health probes",
            "curl",
            "https://curl.se/",
            "curl license (MIT-like)",
            "https://curl.se/docs/copyright.html",
        ),
        (
            "systemd",
            "Service isolation, timers, startup reconciliation and recovery",
            "systemd",
            "https://systemd.io/",
            "LGPL-2.1-or-later for the core; per-file exceptions apply",
            "https://github.com/systemd/systemd/blob/main/LICENSES/README.md; installed /usr/share/doc/systemd/copyright",
        ),
        (
            "UFW",
            "Restricted management and public-service firewall rules",
            "ufw",
            "https://launchpad.net/ufw",
            "GPL-3.0-or-later; included translations BSD-3-Clause",
            "https://deb.debian.org/debian/pool/main/u/ufw/ufw_0.36.2-1.debian.tar.xz (debian/copyright); installed /usr/share/doc/ufw/copyright",
        ),
    ]
    entries = []
    for name, role, package, source, license_name, license_source in definitions:
        entries.append(
            {
                "name": name,
                "inventory_key": package,
                "role": role,
                "source": source,
                "version": f"OS-managed; exact installed identity: dpkg-query -W {package}",
                "license": license_name,
                "license_source": license_source,
                "installed_license": f"/usr/share/doc/{package}/copyright",
            }
        )
    # The mirror runs a rebuilt Debian package, not the distribution binary.
    cache_entry = next(entry for entry in entries if entry["inventory_key"] == "apt-cacher-ng")
    cache_entry["version"] = (
        f"Debian source 3.7.5-1 rebuilt as {ACNG_VERSION} by deploy/build-apt-cacher-ng.sh "
        f"with deploy/{ACNG_PATCH} (Debian #1133890); "
        "exact installed identity: dpkg-query -W apt-cacher-ng"
    )
    entries.extend(
        [
            {
                "name": "tunasync",
                "inventory_key": "tunasync",
                "role": "One-attempt command-provider transfer executor; SUDO owns queue, leases and retry",
                "source": "https://github.com/tuna/tunasync/tree/v0.10.0",
                "version": f"Source pin v0.10.0 in deploy/install-iso-tools.sh; archive SHA-256 {checksum[0]}; installed identity: /usr/local/bin/tunasync --version",
                "license": "GPL-3.0 (upstream LICENSE)",
                "license_source": "https://github.com/tuna/tunasync/blob/v0.10.0/LICENSE",
                "installed_license": "Upstream tag LICENSE and corresponding source at the source URL",
            },
            {
                "name": "Grafana OSS",
                "inventory_key": "grafana",
                "role": "Authenticated private dashboards backed by Prometheus",
                "source": "https://github.com/grafana/grafana/tree/v13.2.3; https://apt.grafana.com/",
                "version": "Source package pin 13.2.3 in deploy/observability-bootstrap.sh; exact installed identity: dpkg-query -W grafana; bootstrap installed-versions.txt records the result",
                "license": "AGPL-3.0 (upstream LICENSE); third-party components retain their notices",
                "license_source": "https://github.com/grafana/grafana/blob/v13.2.3/LICENSE",
                "installed_license": "/usr/share/doc/grafana/copyright and upstream tag LICENSE",
            },
            {
                "name": "Linux WireGuard module",
                "inventory_key": "linux-kernel",
                "role": "Kernel implementation of the private management tunnel",
                "source": "https://www.wireguard.com/; https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/",
                "version": "Host kernel managed separately; exact running identity: uname -r; module identity: modinfo wireguard",
                "license": "GPL-2.0",
                "license_source": "https://www.wireguard.com/#license",
                "installed_license": "Kernel package copyright and /usr/share/common-licenses/GPL-2",
            },
            {
                "name": "Python / SQLite",
                "inventory_key": "python-sqlite",
                "role": "Backend runtime and persistent single-node queue/aggregate database",
                "source": "https://www.python.org/; https://sqlite.org/",
                "version": "Python ABI and wheel pins: .github/workflows/ci.yml, deploy/deploy_entry.sh and backend/requirements.txt; exact runtime identities: release .venv/bin/python --version and Python sqlite3.sqlite_version",
                "license": "Python: PSF and included terms; SQLite: public domain",
                "license_source": "https://docs.python.org/3/license.html; https://sqlite.org/copyright.html",
                "installed_license": "Installed Python license and included SQLite notices",
            },
        ]
    )
    return entries


def validate_installed_inventory(observed: dict, entries: list[dict]) -> None:
    if (
        not isinstance(observed, dict)
        or set(observed) != {"schema", "collected_utc", "versions", "license_material_sha256"}
        or type(observed["schema"]) is not int
        or observed["schema"] != 1
        or not isinstance(observed["versions"], dict)
        or set(observed["versions"]) != {entry["inventory_key"] for entry in entries}
        or not isinstance(observed["license_material_sha256"], dict)
        or not set(observed["license_material_sha256"])
        <= {entry["inventory_key"] for entry in entries}
    ):
        raise ValueError("Installed runtime inventory is incomplete")
    for value in observed["versions"].values():
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9.+:~_ ;()-]{1,200}", value):
            raise ValueError("Invalid installed runtime version")
    if (
        observed["versions"]["tunasync"] != "0.10.0"
        or observed["versions"]["grafana"] != "13.2.3"
        or observed["versions"]["apt-cacher-ng"] != ACNG_VERSION
    ):
        raise ValueError("Installed runtime versions do not match the reviewed source pins")
    if not isinstance(observed["collected_utc"], str):
        raise TypeError("Invalid runtime inventory timestamp")
    timestamp = datetime.fromisoformat(observed["collected_utc"])
    if timestamp.tzinfo is None or timestamp.utcoffset().total_seconds() != 0:
        raise ValueError("Runtime inventory timestamp must be UTC")
    if any(
        not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
        for value in observed["license_material_sha256"].values()
    ):
        raise ValueError("Invalid installed license digest")


def installed_runtime_inventory(deploy: Path = DEPLOY) -> dict:
    """Read the current target's identities; never substitute build-runner package data."""
    if sys.platform != "linux":
        raise ValueError("Installed runtime inventory requires the target Linux host")
    entries = runtime_components(deploy)
    packages = [
        entry["inventory_key"]
        for entry in entries
        if entry["inventory_key"] not in {"tunasync", "linux-kernel", "python-sqlite"}
    ]
    result = subprocess.run(
        [
            "/usr/bin/dpkg-query",
            "-W",
            "-f=${Package}\t${Version}\t${db:Status-Status}\n",
            *packages,
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if result.returncode or len(result.stdout) > 16384:
        raise ValueError("Required target runtime package inventory is unavailable")
    versions = {}
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if (
            len(fields) != 3
            or fields[2] != "installed"
            or fields[0] not in packages
            or fields[0] in versions
        ):
            raise ValueError("Unexpected target package inventory")
        versions[fields[0]] = fields[1]
    if set(versions) != set(packages):
        raise ValueError("Target package inventory is incomplete")
    result = subprocess.run(
        ["/usr/local/bin/tunasync", "--version"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    match = re.search(r"Version:\s*v?([0-9.]+)(?:\s|$)", result.stdout)
    if result.returncode or len(result.stdout) > 4096 or not match:
        raise ValueError("The target tunasync identity is unavailable")
    versions.update(
        {
            "tunasync": match[1],
            "linux-kernel": platform.release(),
            "python-sqlite": f"Python {platform.python_version()}; SQLite {sqlite3.sqlite_version}",
        }
    )
    licenses = {}
    for package in packages:
        path = Path("/usr/share/doc") / package / "copyright"
        if path.is_file() and path.stat().st_size <= LIMIT:
            licenses[package] = sha256(path.read_bytes()).hexdigest()
    observed = {
        "schema": 1,
        "collected_utc": datetime.now(UTC).isoformat(),
        "versions": versions,
        "license_material_sha256": licenses,
    }
    validate_installed_inventory(observed, entries)
    return observed


def runtime_notice(deploy: Path = DEPLOY, *, observed: dict | None = None) -> str:
    entries = runtime_components(deploy)
    if observed is not None:
        validate_installed_inventory(observed, entries)
    sections = [
        (
            "\nTHIRD_PARTY_NOTICES - deployment component register\n\n"
            "These are runtime dependencies installed separately from this application artifact. "
            "Source pins describe the shipped deployment scripts; they do not assert a host's installed version. "
            "For OS-managed packages, inspect the named package with dpkg-query and its installed copyright file. "
            "Monitoring bootstrap also retains package-policy.txt and installed-versions.txt. "
            "Keep that host inventory with deployment/recovery evidence; do not substitute current website releases.\n\n"
            "TUNA is an architectural reference for mirror service organization and tunasync. "
            "SUDO's branding, interface, text, queue and publication adapter are original project work. "
            "This product includes software developed by Eduard Bloch.\n\n"
            "Upstream runtime programs are invoked as separate processes/services; the deployment scripts "
            "install their upstream/distribution binaries without patching their source, except Apt-Cacher NG: "
            f"deploy/build-apt-cacher-ng.sh rebuilds pinned Debian source with deploy/{ACNG_PATCH}, and that "
            "script and patch are the corresponding source of the modification. Preserve accompanying "
            "copyright/license notices. When conveying GPL-covered binaries, provide the corresponding source "
            "and required license material under the applicable terms; publish upstream modifications when required. "
            "Grafana's AGPL also requires the applicable source offer for modified network-facing versions. "
            "The official license/source links and installed package material are retained below.\n"
        )
    ]
    if observed is not None:
        sections.append(
            f"\nInstalled target inventory collected at {observed['collected_utc']}. "
            "The following Installed version fields are observed values from that host; source pins remain separate.\n"
        )
    for entry in entries:
        sections.append(
            "\n"
            + entry["name"]
            + "\n"
            + "\n".join(
                f"{key.replace('_', ' ').title()}: {value}"
                for key, value in entry.items()
                if key not in {"name", "inventory_key"}
            )
            + (
                "\nInstalled version: " + observed["versions"][entry["inventory_key"]]
                if observed is not None
                else ""
            )
            + "\n"
        )
    return "\n".join(sections)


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
                        re.fullmatch(
                            r"(licen[cs]e|copying|notice)([._-].*)?", path.name, re.IGNORECASE
                        )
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
                    r"(licen[cs]e|copying|notice)([._-].*)?", relative, re.IGNORECASE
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


def vendored_notice(root: Path = VENDORED) -> str:
    """Attribute files copied into the frontend source and keep their licence text."""
    sections = [
        "\nVendored frontend assets\n\n"
        "These files are copied into the frontend source rather than installed as packages.\n"
    ]
    for manifest_path in sorted(root.glob("*/manifest.json")):
        folder = manifest_path.parent
        manifest = json.loads(bounded_text(manifest_path))
        for name, digests in sorted(manifest["files"].items()):
            path = (folder / name).resolve()
            if not path.is_relative_to(folder.resolve()):
                raise ValueError("Vendored asset path escapes its folder")
            if sha256(path.read_bytes()).hexdigest() != digests["sha256"]:
                raise ValueError(f"Vendored asset changed; review its source and licence: {name}")
        sections.append(
            f"\n{'=' * 72}\nasset: {manifest['name']}\n"
            f"Source: {manifest['source']}\n"
            f"Files: {', '.join(sorted(manifest['files']))}\n"
            f"Declared license: {manifest['license']}\n"
            f"Changes: {manifest['modification']}\n"
            f"Trademarks: {manifest['trademarks']}\n"
            f"\n--- {manifest['license_file']} ---\n"
            f"{bounded_text(folder / manifest['license_file'])}"
        )
    if len(sections) == 1:
        raise ValueError("Vendored asset inventory is empty")
    return "".join(sections)


def generate(
    inventory: Path, modules: Path, wheels: Path, output: Path, *, deploy: Path = DEPLOY
) -> None:
    entries = frontend_notices(inventory, modules) + wheel_notices(wheels)
    entries.sort(key=lambda row: (row["ecosystem"], row["name"], row["version"]))
    sections = [
        (
            "SUDO dependency notices\n\n"
            "This inventory covers the installed frontend production dependency graph (including build-time peers) "
            "and third-party Python wheels shipped in this application release. Inclusion does not imply "
            "that all frontend dependency code is bundled. Original license texts follow unchanged.\n\n"
            "The deployment component register follows; externally mirrored distribution images remain "
            "separate upstream distributions with their own accompanying license material. This file does not assign a license "
            "to the SUDO project's original source code.\n"
        )
    ]
    sections.append(runtime_notice(deploy))
    sections.append(vendored_notice())
    for entry in entries:
        sections.append(
            f"\n{'=' * 72}\n{entry['ecosystem']}: {entry['name']} {entry['version']}\n"
            f"Role: {'Frontend production/build dependency' if entry['ecosystem'] == 'npm' else 'Backend runtime dependency'}\n"
            f"Source: {'https://www.npmjs.com/package/' if entry['ecosystem'] == 'npm' else 'https://pypi.org/project/'}{entry['name']}\n"
            f"Declared license: {entry['declared_license']}\n"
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
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--installed-runtime", action="store_true")
    parser.add_argument("--deploy", type=Path, default=DEPLOY)
    parser.add_argument("--modules", type=Path, default=Path("frontend/node_modules"))
    parser.add_argument("--wheels", type=Path, default=Path("artifacts/wheels"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.installed_runtime:
        if args.inventory is not None:
            parser.error(
                "Installed target inventory and build dependency inventory are separate modes"
            )
        if args.output is None:
            parser.error("Installed target inventory requires an explicit private --output path")
        observed = installed_runtime_inventory(args.deploy)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            runtime_notice(args.deploy, observed=observed), encoding="utf-8", newline="\n"
        )
        args.output.with_suffix(".json").write_text(
            json.dumps(observed, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        print(
            json.dumps(
                {
                    "runtime_components": len(observed["versions"]),
                    "inventory_schema": observed["schema"],
                    "collected_utc": observed["collected_utc"],
                }
            )
        )
    else:
        if args.inventory is None:
            parser.error("Build notices require --inventory")
        generate(
            args.inventory,
            args.modules,
            args.wheels,
            args.output or Path("frontend/dist/third-party-notices.txt"),
            deploy=args.deploy,
        )
