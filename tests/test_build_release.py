import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location('build_release', Path(__file__).resolve().parents[1] / 'scripts/build_release.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def test_unrelated_registry_package_cannot_replace_local_application(tmp_path, monkeypatch):
    frontend = tmp_path / 'frontend/dist'
    frontend.mkdir(parents=True)
    (frontend / 'index.html').write_text('<html></html>')
    wheels = tmp_path / 'wheels'
    wheels.mkdir()
    (wheels / 'backend-0.2.4.1-py3-none-any.whl').write_bytes(b'wrong package')
    monkeypatch.setattr(builder, 'ROOT', tmp_path)
    with pytest.raises(ValueError, match='local sudo-mirror application wheel'):
        builder.build(tmp_path / 'output', wheels, 'a' * 40, 'test', 1)
    assert not (tmp_path / 'output').exists()
