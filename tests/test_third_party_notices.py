import importlib.util
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "notices", Path(__file__).parents[1] / "scripts/third_party_notices.py"
)
notices = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(notices)


def frontend(tmp_path):
    modules = tmp_path / "node_modules"
    package = modules / "example"
    package.mkdir(parents=True)
    (package / "package.json").write_text(json.dumps({"name": "example", "version": "1.0.0"}))
    (package / "LICENSE").write_text("Exact upstream notice.\nCopyright example author.\n")
    inventory = tmp_path / "inventory.json"
    inventory.write_text(
        json.dumps(
            {
                "MIT": [
                    {
                        "name": "example",
                        "versions": ["1.0.0"],
                        "paths": [str(package)],
                        "license": "MIT",
                    }
                ]
            }
        )
    )
    return inventory, modules, package


def wheel(tmp_path, license=True):
    folder = tmp_path / "wheels"
    folder.mkdir(exist_ok=True)
    with zipfile.ZipFile(folder / "example-1.0.0-py3-none-any.whl", "w") as archive:
        archive.writestr(
            "example-1.0.0.dist-info/METADATA",
            "Name: example\nVersion: 1.0.0\nLicense-Expression: MIT\n",
        )
        if license:
            archive.writestr(
                "example-1.0.0.dist-info/licenses/LICENSE", "Python upstream notice.\n"
            )
    return folder


def test_preserves_text_without_exporting_build_machine_paths(tmp_path):
    inventory, modules, package = frontend(tmp_path)
    output = tmp_path / "third-party.txt"
    notices.generate(inventory, modules, wheel(tmp_path), output)
    text = output.read_text()
    assert (package / "LICENSE").read_text() in text
    assert "Python upstream notice.\n" in text
    assert str(tmp_path) not in text
    assert "npm: example 1.0.0" in text and "pypi: example 1.0.0" in text
    assert "does not assign a license" in text
    assert "THIRD_PARTY_NOTICES - deployment component register" in text
    assert "Role:" in text and "Source:" in text
    assert "Vendored frontend assets" in text


def test_vendored_assets_keep_their_source_licence_and_trademark_notice():
    text = notices.vendored_notice()
    assert "asset: Dashboard Icons: Debian and Ubuntu logos" in text
    assert "github.com/homarr-labs/dashboard-icons/tree/" in text
    assert "Files: debian-linux.svg, ubuntu-linux.svg" in text
    assert "Apache License" in text and "Version 2.0, January 2004" in text
    assert "registered trademark of Canonical Ltd." in text
    assert "replaced by an equivalent fill attribute" in text


def test_changed_or_missing_vendored_assets_need_review(tmp_path):
    shutil.copytree(notices.VENDORED, tmp_path / "vendor")
    asset = tmp_path / "vendor" / "dashboard-icons" / "ubuntu-linux.svg"
    asset.write_text(asset.read_text().replace("#ea4f06", "#000000"))
    with pytest.raises(ValueError, match="Vendored asset changed"):
        notices.vendored_notice(tmp_path / "vendor")
    with pytest.raises(ValueError, match="inventory is empty"):
        notices.vendored_notice(tmp_path / "empty")


def test_rejects_inventory_outside_installed_modules(tmp_path):
    inventory, modules, _ = frontend(tmp_path)
    entries = json.loads(inventory.read_text())
    entries["MIT"][0]["paths"] = [str(tmp_path)]
    inventory.write_text(json.dumps(entries))
    with pytest.raises(ValueError, match="escapes"):
        notices.frontend_notices(inventory, modules)


def test_missing_notices_require_review(tmp_path):
    inventory, modules, package = frontend(tmp_path)
    (package / "LICENSE").unlink()
    with pytest.raises(ValueError, match="license review"):
        notices.frontend_notices(inventory, modules)
    with pytest.raises(ValueError, match="license review"):
        notices.wheel_notices(wheel(tmp_path, license=False))


def test_changed_package_identity_is_rejected(tmp_path):
    inventory, modules, package = frontend(tmp_path)
    (package / "package.json").write_text('{"name":"other","version":"1.0.0"}')
    with pytest.raises(ValueError, match="does not match"):
        notices.frontend_notices(inventory, modules)


def test_runtime_register_distinguishes_pins_from_installed_inventory():
    entries = {entry["name"]: entry for entry in notices.runtime_components()}
    required = {
        "Nginx",
        "POSIX ACL utilities",
        "Apt-Cacher NG",
        "tunasync",
        "Prometheus",
        "Grafana OSS",
        "Prometheus Node Exporter",
        "rsync",
        "WireGuard tools",
        "Linux WireGuard module",
    }
    assert required <= entries.keys()
    for entry in entries.values():
        assert set(entry) == {
            "name",
            "inventory_key",
            "role",
            "source",
            "version",
            "license",
            "license_source",
            "installed_license",
        }
        assert all(isinstance(value, str) and value for value in entry.values())
        assert entry["source"].startswith("https://")
        assert entry["license_source"].startswith("https://")
    assert "Source pin v0.10.0" in entries["tunasync"]["version"]
    assert (
        "a0fd99e18b9b04c1b30e610d24915ab3a1d5cfdb669358659a7719815e651411"
        in entries["tunasync"]["version"]
    )
    assert "Source package pin 13.2.3" in entries["Grafana OSS"]["version"]
    acl = entries["POSIX ACL utilities"]
    assert acl["inventory_key"] == "acl"
    assert acl["installed_license"] == "/usr/share/doc/acl/copyright"
    assert "GPL-2.0-or-later" in acl["license"]
    assert "libacl" in acl["license"] and "LGPL-2.1-or-later" in acl["license"]
    assert "tools/setfacl.c" in acl["license"]
    for name in required - {"tunasync", "Grafana OSS", "Linux WireGuard module", "Apt-Cacher NG"}:
        assert entries[name]["version"].startswith(
            "OS-managed; exact installed identity: dpkg-query"
        )
    cache = entries["Apt-Cacher NG"]
    assert "rebuilt as 3.7.5-1+sudo1 by deploy/build-apt-cacher-ng.sh" in cache["version"]
    assert "apt-cacher-ng-free-upstream-tls.patch" in cache["version"]
    assert cache["installed_license"] == "/usr/share/doc/apt-cacher-ng/copyright"
    text = notices.runtime_notice()
    assert "do not assert a host's installed version" in text
    assert "This product includes software developed by Eduard Bloch." in text
    assert "corresponding source" in text and "modified network-facing versions" in text
    assert "except Apt-Cacher NG" in text


PINNED = (
    "install-iso-tools.sh",
    "observability-bootstrap.sh",
    "build-apt-cacher-ng.sh",
    "apt-cacher-ng-free-upstream-tls.patch",
)


@pytest.mark.parametrize(
    "filename,old,new",
    [
        ("install-iso-tools.sh", "/v0.10.0/", "/v0.11.0/"),
        ("observability-bootstrap.sh", "grafana_version=13.2.3", "grafana_version=14.0.0"),
        ("build-apt-cacher-ng.sh", "version=3.7.5-1+sudo1", "version=3.7.5-1+sudo2"),
        ("apt-cacher-ng-free-upstream-tls.patch", "BIO_CLOSE);", "BIO_NOCLOSE);"),
    ],
)
def test_changed_runtime_pins_need_an_explicit_license_review(tmp_path, filename, old, new):
    for name in PINNED:
        shutil.copyfile(notices.DEPLOY / name, tmp_path / name)
    path = tmp_path / filename
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))
    with pytest.raises(ValueError, match="pins changed"):
        notices.runtime_components(tmp_path)


def observed_inventory():
    return {
        "schema": 1,
        "collected_utc": "2026-10-08T09:00:00+00:00",
        "versions": {
            entry["inventory_key"]: "0.10.0"
            if entry["name"] == "tunasync"
            else "13.2.3"
            if entry["name"] == "Grafana OSS"
            else notices.ACNG_VERSION
            if entry["name"] == "Apt-Cacher NG"
            else "1.0-test"
            for entry in notices.runtime_components()
        },
        "license_material_sha256": {},
    }


def test_observed_inventory_is_displayed_separately_from_source_pins():
    observed = observed_inventory()
    observed["versions"]["nginx"] = "1.22.1-9+deb12u3"
    text = notices.runtime_notice(observed=observed)
    assert "Installed version: 1.22.1-9+deb12u3" in text
    assert "Source pin v0.10.0" in text
    assert "observed values from that host" in text
    assert "Installed version:" not in notices.runtime_notice()


@pytest.mark.parametrize("package", ["rsync", "acl"])
def test_missing_required_runtime_role_cannot_be_accepted_as_a_complete_inventory(package):
    observed = observed_inventory()
    del observed["versions"][package]
    with pytest.raises(ValueError, match="incomplete"):
        notices.runtime_notice(observed=observed)


def test_installed_inventory_reads_only_target_identities(monkeypatch):
    observed = observed_inventory()
    observed["versions"]["acl"] = "2.3.2-2+b1"
    calls = []

    def run(arguments, **options):
        calls.append(arguments)
        assert options["capture_output"] and options["timeout"] <= 15
        if arguments[0].endswith("dpkg-query"):
            assert arguments[:3] == [
                "/usr/bin/dpkg-query",
                "-W",
                "-f=${Package}\t${Version}\t${db:Status-Status}\n",
            ]
            assert "acl" in arguments[3:]
            return subprocess.CompletedProcess(
                arguments,
                0,
                stdout="".join(
                    f"{package}\t{observed['versions'][package]}\tinstalled\n"
                    for package in arguments[3:]
                ),
            )
        assert arguments == ["/usr/local/bin/tunasync", "--version"]
        return subprocess.CompletedProcess(arguments, 0, stdout="Version: v0.10.0\n")

    monkeypatch.setattr(notices.sys, "platform", "linux")
    monkeypatch.setattr(notices.platform, "release", lambda: "6.1.0-test-amd64")
    monkeypatch.setattr(notices.platform, "python_version", lambda: "3.13.8")
    monkeypatch.setattr(notices.subprocess, "run", run)
    inventory = notices.installed_runtime_inventory()
    assert len(calls) == 2
    assert inventory["versions"]["tunasync"] == "0.10.0"
    assert inventory["versions"]["grafana"] == "13.2.3"
    assert inventory["versions"]["acl"] == observed["versions"]["acl"]
    assert "Python " in inventory["versions"]["python-sqlite"]
    assert inventory["versions"]["linux-kernel"] == notices.platform.release()


@pytest.mark.parametrize("package,version", [("tunasync", "0.11.0"), ("apt-cacher-ng", "3.7.5-1")])
def test_wrong_installed_pin_cannot_be_relabelled_as_an_observed_match(package, version):
    observed = observed_inventory()
    observed["versions"][package] = version
    with pytest.raises(ValueError, match="do not match"):
        notices.runtime_notice(observed=observed)
