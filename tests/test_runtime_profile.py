"""Host and filesystem boundaries of the explicitly named provisioning profile."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
spec = importlib.util.spec_from_file_location("runtime_profile", DEPLOY / "runtime_profile.py")
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)
COMMIT = "a" * 40


@pytest.fixture
def host(tmp_path, monkeypatch):
    for folder in ("etc", "proc/1", "run", "opt/sudo/releases"):
        (tmp_path / folder).mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc/os-release").write_text('ID=debian\nVERSION_ID="13"\n')
    (tmp_path / "proc/1/comm").write_text("systemd\n")
    monkeypatch.setattr(profile, "ROOT", tmp_path)
    monkeypatch.setattr(profile, "require_privileged_host", lambda: None)
    # Model root ownership with this test's actual user; mode/link checks still
    # use real filesystem metadata. QEMU separately exercises actual root.
    monkeypatch.setattr(profile, "ROOT_UID", tmp_path.stat().st_uid)
    monkeypatch.setattr(profile, "ROOT_GID", tmp_path.stat().st_gid)
    answers = {
        "dpkg": "amd64",
        "ip": '[{"addr_info":[{"local":"45.77.174.139"}]}]',
        "systemd-detect-virt": "qemu",
    }
    monkeypatch.setattr(profile, "command", lambda arguments: answers[arguments[0]])
    return tmp_path, answers


@pytest.fixture
def guest(host):
    if os.name != "posix":
        pytest.skip("Real Unix mode and symbolic-link boundaries require Linux")
    root, answers = host
    marker = root / "run/sudo-recovery-ci.json"
    marker.write_text('{"profile":"ci-reduced","format":1}')
    marker.chmod(0o600)
    release = root / "opt/sudo/releases" / COMMIT
    release.mkdir()
    (release / "release.env").write_text("SUDO_COMMIT=" + COMMIT + "\n")
    (release / "release.env").chmod(0o644)
    (root / "opt/sudo/current").symlink_to(release)
    return root, answers


def test_development_requires_real_expected_address_and_fixed_budget(host):
    _, answers = host
    assert profile.validate_profile("development", None)["iso_size_bytes"] == 10 * 1024**3
    answers["ip"] = '[{"addr_info":[{"local":"45.77.174.1390"}]}]'
    with pytest.raises(profile.ProfileError, match="development_host_identity_invalid"):
        profile.validate_profile("development", None)


def test_ci_capacity_cannot_change_development_capacity(host):
    with pytest.raises(profile.ProfileError, match="development_capacity_is_fixed"):
        profile.validate_profile("development", None, 4 * 1024**3)


@pytest.mark.parametrize(
    "debian,pid1,architecture",
    [("12", "systemd", "amd64"), ("13", "bash", "amd64"), ("13", "systemd", "arm64")],
)
def test_os_init_and_architecture_are_required(host, debian, pid1, architecture):
    root, answers = host
    (root / "etc/os-release").write_text("ID=debian\nVERSION_ID=" + debian)
    (root / "proc/1/comm").write_text(pid1)
    answers["dpkg"] = architecture
    with pytest.raises(profile.ProfileError):
        profile.validate_profile("development", None)


@pytest.mark.parametrize("virtualization", ["qemu", "kvm"])
def test_explicit_marked_guest_and_exact_release_allow_only_fixed_ci_budget(guest, virtualization):
    _, answers = guest
    answers["systemd-detect-virt"] = virtualization
    answers["ip"] = "invalid: CI must not inspect or spoof a development address"
    assert profile.validate_profile("ci-reduced", COMMIT) == {
        "profile": "ci-reduced",
        "iso_size_bytes": 4 * 1024**3,
        "system_reserve_bytes": 2 * 1024**3,
    }
    with pytest.raises(profile.ProfileError, match="ci_capacity_is_fixed"):
        profile.validate_profile("ci-reduced", COMMIT, 128 * 1024**2)


@pytest.mark.parametrize("virtualization", ["docker", "none", "vmware", "qemu\nkvm"])
def test_ci_marker_does_not_authorize_non_qemu_hosts(guest, virtualization):
    _, answers = guest
    answers["systemd-detect-virt"] = virtualization
    with pytest.raises(profile.ProfileError, match="qemu_guest_required"):
        profile.validate_profile("ci-reduced", COMMIT)


@pytest.mark.parametrize(
    "content",
    [
        "{}",
        '{"profile":"ci-reduced","format":true}',
        '{"profile":"ci-reduced","format":1.0}',
        '{"profile":"ci-reduced","format":1,"extra":1}',
        '{"profile":"ci-reduced","format":1,"format":1}',
    ],
)
def test_marker_schema_is_exact_and_rejects_duplicates(guest, content):
    root, _ = guest
    (root / "run/sudo-recovery-ci.json").write_text(content)
    with pytest.raises(profile.ProfileError):
        profile.validate_profile("ci-reduced", COMMIT)


@pytest.mark.parametrize("mode", [0o644, 0o660, 0o400])
def test_marker_requires_exact_private_mode(guest, mode):
    root, _ = guest
    (root / "run/sudo-recovery-ci.json").chmod(mode)
    with pytest.raises(profile.ProfileError, match="unsafe_identity_file"):
        profile.validate_profile("ci-reduced", COMMIT)


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_marker_cannot_be_aliased(guest, kind):
    root, _ = guest
    marker = root / "run/sudo-recovery-ci.json"
    other = root / "run/other"
    if kind == "symlink":
        marker.rename(other)
        marker.symlink_to(other)
    else:
        os.link(marker, other)
    with pytest.raises(profile.ProfileError, match="unsafe_identity_file"):
        profile.validate_profile("ci-reduced", COMMIT)


def test_marker_and_release_ownership_are_required(guest, monkeypatch):
    monkeypatch.setattr(profile, "ROOT_UID", profile.ROOT_UID + 1)
    with pytest.raises(profile.ProfileError):
        profile.validate_profile("ci-reduced", COMMIT)


@pytest.mark.parametrize("commit", [None, "main", "a" * 39, "b" * 40])
def test_ci_requires_exact_full_installed_commit(guest, commit):
    with pytest.raises(profile.ProfileError):
        profile.validate_profile("ci-reduced", commit)


@pytest.mark.parametrize(
    "damage",
    [
        "writable",
        "release_env_mismatch",
        "release_env_link",
        "current_directory",
        "release_parent_link",
    ],
)
def test_release_identity_cannot_be_substituted(guest, damage):
    root, _ = guest
    current = root / "opt/sudo/current"
    final = current.resolve()
    env = final / "release.env"
    if damage == "writable":
        final.chmod(0o775)
    elif damage == "release_env_mismatch":
        env.write_text("SUDO_COMMIT=" + "b" * 40)
    elif damage == "release_env_link":
        env.rename(final / "other")
        env.symlink_to(final / "other")
    elif damage == "current_directory":
        current.unlink()
        current.mkdir()
    else:
        releases = final.parent
        releases.rename(root / "opt/other")
        releases.symlink_to(root / "opt/other")
    with pytest.raises(profile.ProfileError):
        profile.validate_profile("ci-reduced", COMMIT)


def test_cli_refuses_unprivileged_or_unidentified_real_host_without_mutation():
    result = subprocess.run(
        [
            sys.executable,
            str(DEPLOY / "runtime_profile.py"),
            "--profile",
            "ci-reduced",
            "--commit",
            COMMIT,
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1
    assert json.loads(result.stdout)["result"] == "refused"
    assert not result.stderr
