import importlib.util
import json
from pathlib import Path
import zipfile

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
