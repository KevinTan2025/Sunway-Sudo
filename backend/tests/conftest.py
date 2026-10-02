from pathlib import Path

import pytest

from sudo_mirror.database import initialize


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    path = tmp_path / "state.sqlite3"
    initialize(path)
    return path
