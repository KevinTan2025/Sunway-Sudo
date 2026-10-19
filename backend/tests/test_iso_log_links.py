import os

import pytest

from sudo_mirror.iso.trust import IntegrityError
from sudo_mirror.iso.worker import tree_bytes


LOG = "iso_2026-10-19_15_42.log"


def symlink(path, target):
    try:
        path.symlink_to(target)
    except OSError as error:
        if os.name == "nt" and getattr(error, "winerror", None) == 1314:
            pytest.skip("Windows account cannot create symbolic links")
        raise


@pytest.mark.parametrize("suffix", ["", ".fail"])
def test_tunasync_latest_counts_regular_success_or_failure_log_once(tmp_path, suffix):
    logs = tmp_path / "attempt" / "logs"
    logs.mkdir(parents=True)
    (logs / (LOG + suffix)).write_bytes(b"transfer diagnostic")
    symlink(logs / "latest", LOG + suffix)
    assert tree_bytes(tmp_path) == len(b"transfer diagnostic")


@pytest.mark.parametrize(
    "target",
    [LOG + ".fail.extra", LOG + ".fail.fail", "other.log.fail", "../" + LOG, "nested/" + LOG],
)
def test_tunasync_latest_rejects_unexpected_names_or_relative_escape(tmp_path, target):
    logs = tmp_path / "logs"
    logs.mkdir()
    destination = logs / target
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(b"diagnostic")
    symlink(logs / "latest", target)
    with pytest.raises(IntegrityError, match="unexpected symbolic link"):
        tree_bytes(tmp_path)


def test_tunasync_latest_rejects_absolute_target(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    target = logs / (LOG + ".fail")
    target.write_bytes(b"diagnostic")
    symlink(logs / "latest", target)
    with pytest.raises(IntegrityError, match="unexpected symbolic link"):
        tree_bytes(tmp_path)


@pytest.mark.parametrize("kind", ["missing", "directory", "symlink"])
def test_tunasync_latest_requires_existing_regular_non_symlink_target(tmp_path, kind):
    logs = tmp_path / "logs"
    logs.mkdir()
    target = logs / (LOG + ".fail")
    if kind == "directory":
        target.mkdir()
    if kind == "symlink":
        (logs / "actual").write_bytes(b"diagnostic")
        symlink(target, "actual")
    symlink(logs / "latest", target.name)
    with pytest.raises(IntegrityError, match="unexpected symbolic link"):
        tree_bytes(tmp_path)


@pytest.mark.parametrize("directory,link_name", [("content", "latest"), ("logs", "other")])
def test_tunasync_log_link_exception_applies_only_to_logs_latest(tmp_path, directory, link_name):
    parent = tmp_path / directory
    parent.mkdir()
    (parent / (LOG + ".fail")).write_bytes(b"diagnostic")
    symlink(parent / link_name, LOG + ".fail")
    with pytest.raises(IntegrityError, match="unexpected symbolic link"):
        tree_bytes(tmp_path)
