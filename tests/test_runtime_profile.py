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


@pytest.mark.parametrize("address,expected_status", [("45.77.174.139", 0), ("89.23.82.43", 1)])
def test_default_provisioning_cli_only_accepts_development_host(
    host, monkeypatch, capsys, address, expected_status
):
    _, answers = host
    answers["ip"] = json.dumps([{"addr_info": [{"local": address}]}])
    monkeypatch.setattr(sys, "argv", ["runtime_profile.py", "--pre-install"])
    assert profile.main() == expected_status
    result = json.loads(capsys.readouterr().out)
    if expected_status == 0:
        assert result["profile"] == "development"
        assert result["iso_size_bytes"] == 10 * 1024**3
    else:
        assert result == {"result": "refused", "reason": "development_host_identity_invalid"}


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


@pytest.fixture
def mirror(host, monkeypatch):
    root, answers = host
    addresses = [
        {
            "ifname": "eth0",
            "addr_info": [{"family": "inet", "scope": "global", "local": "89.23.82.43"}],
        }
    ]
    mounts = {
        "/": {
            "target": "/",
            "source": "/dev/sda1",
            "fstype": "ext4",
            "uuid": profile.MIRROR_ROOT_UUID,
            "maj:min": "8:1",
            "options": "rw,relatime",
        },
        "/srv/mirror": {
            "target": "/srv/mirror",
            "source": "/dev/sda2",
            "fstype": "ext4",
            "uuid": profile.MIRROR_DATA_UUID,
            "maj:min": "8:2",
            "options": "rw,relatime",
        },
    }
    disk = {
        "name": "/dev/sda",
        "type": "disk",
        "size": 500 * 1024**3,
        "children": [
            {
                "name": "/dev/sda1",
                "type": "part",
                "size": 53551824896,
                "fstype": "ext4",
                "uuid": profile.MIRROR_ROOT_UUID,
                "maj:min": "8:1",
            },
            {
                "name": "/dev/sda2",
                "type": "part",
                "size": 450 * 1024**3,
                "fstype": "ext4",
                "uuid": profile.MIRROR_DATA_UUID,
                "maj:min": "8:2",
            },
            {
                "name": "/dev/sda14",
                "type": "part",
                "size": 3145728,
                "fstype": None,
                "uuid": None,
                "maj:min": "8:14",
            },
            {
                "name": "/dev/sda15",
                "type": "part",
                "size": 130023424,
                "fstype": "vfat",
                "uuid": "853A-4DBC",
                "maj:min": "8:15",
            },
        ],
    }
    identity = {"vm": profile.MIRROR_VM_UUID}
    calls = []

    def command(args):
        calls.append(args)
        if args[0] == "ip":
            return json.dumps(addresses)
        if args[0] == "findmnt":
            return json.dumps({"filesystems": [mounts[args[4]]]})
        if args[0] == "lsblk":
            return json.dumps({"blockdevices": [disk]})
        return answers[args[0]]

    monkeypatch.setattr(profile, "command", command)

    def root_file(path, **kwargs):
        assert path == root / "sys/class/dmi/id/product_uuid"
        return identity["vm"].encode()

    monkeypatch.setattr(profile, "root_file", root_file)
    directories = []
    monkeypatch.setattr(profile, "root_directory", lambda path: directories.append(path))
    return addresses, mounts, disk, identity, calls, directories


def test_mirror_adopts_only_exact_existing_partition_without_an_image(mirror, host):
    result = profile.validate_install_target("mirror-development")
    assert result["storage_mode"] == "existing-mount"
    assert result["iso_size_bytes"] == 483183820800
    assert result["iso_uuid"] == "6ed79e36-f568-4a0d-afe7-dbab869b144f"
    assert result["iso_device"] == "/dev/sda2"
    assert result["storage_image_dir"] == "/srv/mirror/.sudo-storage"
    assert result["public_ipv4"] == "89.23.82.43" and result["network_interface"] == "eth0"
    assert mirror[-1] == [host[0] / "srv", host[0] / "srv/mirror"]
    assert {row[0] for row in mirror[-2]} == {"dpkg", "ip", "findmnt", "lsblk"}


def test_production_reuses_exact_physical_identity_with_explicit_origin(mirror):
    result = profile.validate_install_target("production")
    assert result["profile"] == "production"
    assert result["environment"] == "production"
    assert result["public_base_url"] == "https://sudo.kevin.moe"
    assert result["storage_mode"] == "existing-mount"
    assert result["iso_uuid"] == "6ed79e36-f568-4a0d-afe7-dbab869b144f"
    assert result["iso_device"] == "/dev/sda2"
    assert result["iso_size_bytes"] == 450 * 1024**3
    assert result["public_ipv4"] == "89.23.82.43"
    assert {row[0] for row in mirror[-2]} == {"dpkg", "ip", "findmnt", "lsblk"}


@pytest.mark.parametrize("kind", ["dev-ip", "vm", "root", "data", "missing-data", "disk-size"])
def test_production_rejects_development_and_changed_physical_identity(mirror, kind):
    addresses, mounts, disk, identity, *_ = mirror
    if kind == "dev-ip":
        addresses[0]["addr_info"][0]["local"] = "45.77.174.139"
    elif kind == "vm":
        identity["vm"] = profile.DEVELOPMENT_VM_UUID
    elif kind in ("root", "data"):
        mounts["/" if kind == "root" else "/srv/mirror"]["uuid"] = "unrelated-filesystem"
    elif kind == "missing-data":
        mounts["/srv/mirror"]["target"] = "/"
    else:
        disk["size"] -= 1024
    with pytest.raises(profile.ProfileError, match="mirror_.*invalid"):
        profile.validate_install_target("production")


def test_production_capacity_is_fixed_and_existing_release_must_match(mirror, monkeypatch):
    with pytest.raises(profile.ProfileError, match="mirror_capacity_is_fixed"):
        profile.validate_profile("production", None, 10 * 1024**3)
    checked = []
    monkeypatch.setattr(profile, "managed_release", lambda commit: checked.append(commit))
    profile.validate_profile("production", COMMIT)
    assert checked == [COMMIT]


@pytest.mark.parametrize(
    "kind",
    ["old-host", "wrong-interface", "missing-addresses", "wrong-family", "wrong-scope", "wrong-vm"],
)
def test_mirror_refuses_address_or_machine_substitution(mirror, kind):
    addresses, _, _, identity, *_ = mirror
    if kind == "wrong-vm":
        identity["vm"] = "00000000-0000-0000-0000-000000000000"
    elif kind == "old-host":
        addresses[0]["addr_info"][0]["local"] = "45.77.174.139"
    elif kind == "wrong-interface":
        addresses[0]["ifname"] = "enp1s0"
    elif kind == "missing-addresses":
        addresses[0]["addr_info"] = None
    else:
        addresses[0]["addr_info"][0]["family" if kind == "wrong-family" else "scope"] = "unexpected"
    with pytest.raises(profile.ProfileError, match="mirror_.*_invalid"):
        profile.validate_install_target("mirror-development")


@pytest.mark.parametrize("target", ["/", "/srv/mirror"])
@pytest.mark.parametrize(
    "field,value",
    [
        ("target", "/srv"),
        ("source", "/dev/loop0"),
        ("fstype", "xfs"),
        ("uuid", "unknown"),
        ("maj:min", "unknown"),
        ("options", "ro,relatime"),
    ],
)
def test_mirror_requires_exact_rw_ext4_mount_identity(mirror, target, field, value):
    mirror[1][target][field] = value
    with pytest.raises(profile.ProfileError, match="mirror_mount_identity_invalid"):
        profile.validate_install_target("mirror-development")


def test_mirror_mount_must_be_distinct_from_root(mirror):
    mirror[1]["/srv/mirror"]["maj:min"] = "8:1"
    with pytest.raises(profile.ProfileError, match="mirror_data_must_be_distinct"):
        profile.validate_install_target("mirror-development")


@pytest.mark.parametrize(
    "field,value",
    [
        ("name", "/dev/sdb2"),
        ("type", "loop"),
        ("size", 10 * 1024**3),
        ("size", "483183820800"),
        ("fstype", "xfs"),
        ("uuid", "unknown"),
        ("maj:min", "8:3"),
    ],
)
def test_mirror_partition_must_match_the_mounted_filesystem_and_capacity(mirror, field, value):
    mirror[2]["children"][1][field] = value
    with pytest.raises(profile.ProfileError, match="mirror_partition_identity_invalid"):
        profile.validate_install_target("mirror-development")


def test_mirror_rejects_capacity_overrides_and_checks_installed_commit(mirror, monkeypatch):
    with pytest.raises(profile.ProfileError, match="mirror_capacity_is_fixed"):
        profile.validate_profile("mirror-development", None, 10 * 1024**3)
    checked = []
    monkeypatch.setattr(profile, "managed_release", lambda commit: checked.append(commit))
    profile.validate_profile("mirror-development", COMMIT)
    assert checked == [COMMIT]


def test_ci_initial_install_still_requires_marker_and_qemu_but_not_existing_release(guest):
    root, answers = guest
    (root / "opt/sudo/current").unlink()
    assert profile.validate_install_target("ci-reduced")["iso_size_bytes"] == profile.CI_ISO_BYTES
    with pytest.raises(profile.ProfileError, match="full_commit_required"):
        profile.validate_profile("ci-reduced", None)
    answers["systemd-detect-virt"] = "docker"
    with pytest.raises(profile.ProfileError, match="qemu_guest_required"):
        profile.validate_install_target("ci-reduced")


def test_management_rollback_does_not_depend_on_data_mount_or_installed_release(
    mirror, monkeypatch
):
    del mirror[1]["/srv/mirror"]
    monkeypatch.setattr(
        profile, "managed_release", lambda _: pytest.fail("rollback needs no release")
    )
    profile.validate_management_rollback_target()
    assert not any(args[0] == "lsblk" or "/srv/mirror" in args for args in mirror[-2])
    assert mirror[-1] == []


@pytest.mark.parametrize("kind", ["vm", "ip", "interface", "root-uuid", "root-device"])
def test_management_rollback_still_refuses_wrong_host_identity(mirror, kind):
    addresses, mounts, _, identity, *_ = mirror
    if kind == "vm":
        identity["vm"] = "wrong"
    elif kind == "ip":
        addresses[0]["addr_info"][0]["local"] = "45.77.174.139"
    elif kind == "interface":
        addresses[0]["ifname"] = "enp1s0"
    else:
        mounts["/"]["uuid" if kind == "root-uuid" else "source"] = "wrong"
    with pytest.raises(profile.ProfileError):
        profile.validate_management_rollback_target()


@pytest.fixture
def development_management(mirror):
    addresses, mounts, _, identity, *_ = mirror
    addresses[0]["ifname"] = profile.DEVELOPMENT_INTERFACE
    addresses[0]["addr_info"][0]["local"] = profile.DEVELOPMENT_IPV4
    mounts["/"]["source"] = "/dev/vda2"
    mounts["/"]["uuid"] = profile.DEVELOPMENT_ROOT_UUID
    mounts["/"]["maj:min"] = "254:2"
    identity["vm"] = profile.DEVELOPMENT_VM_UUID
    del mounts["/srv/mirror"]
    return mirror


def test_development_rollback_ignores_missing_data_release_and_free_space(
    development_management, monkeypatch
):
    monkeypatch.setattr(
        profile, "managed_release", lambda _: pytest.fail("rollback needs no release")
    )
    monkeypatch.setattr(
        profile.os,
        "statvfs",
        lambda _: pytest.fail("rollback needs no free-space budget"),
        raising=False,
    )
    profile.validate_development_management_rollback_target()
    assert development_management[-1] == []
    assert development_management[-2] == [
        ["dpkg", "--print-architecture"],
        ["ip", "-j", "-4", "address", "show", "scope", "global"],
        [
            "findmnt",
            "--json",
            "--bytes",
            "--mountpoint",
            "/",
            "--output",
            "TARGET,SOURCE,FSTYPE,UUID,MAJ:MIN,OPTIONS",
        ],
    ]


@pytest.mark.parametrize(
    "kind", ["vm", "ip", "interface", "family", "scope", "root-uuid", "root-device", "root-ro"]
)
def test_development_rollback_refuses_identity_substitution(development_management, kind):
    addresses, mounts, _, identity, *_ = development_management
    if kind == "vm":
        identity["vm"] = profile.MIRROR_VM_UUID
    elif kind == "ip":
        addresses[0]["addr_info"][0]["local"] = profile.MIRROR_IPV4
    elif kind == "interface":
        addresses[0]["ifname"] = profile.MIRROR_INTERFACE
    elif kind in ("family", "scope"):
        addresses[0]["addr_info"][0][kind] = "wrong"
    else:
        field = {"root-uuid": "uuid", "root-device": "source", "root-ro": "options"}[kind]
        mounts["/"][field] = "wrong"
    with pytest.raises(profile.ProfileError, match="development_.*_invalid"):
        profile.validate_development_management_rollback_target()


@pytest.mark.parametrize("addresses", [{}, [None], [{"addr_info": None}], ["wrong"]])
def test_development_rollback_rejects_malformed_network_identity(
    development_management, monkeypatch, addresses
):
    original = profile.command
    monkeypatch.setattr(
        profile,
        "command",
        lambda args: json.dumps(addresses) if args[0] == "ip" else original(args),
    )
    with pytest.raises(profile.ProfileError, match="development_host_address_invalid"):
        profile.validate_development_management_rollback_target()


@pytest.mark.skipif(os.name != "posix", reason="actual Unix directory mode and symbolic link guard")
@pytest.mark.parametrize("damage", ["writable", "symlink", "file"])
def test_mirror_mount_directory_cannot_be_aliased_or_writable(host, damage):
    root, _ = host
    directory = root / "mirror"
    if damage == "file":
        directory.write_text("not a directory")
    elif damage == "symlink":
        directory.symlink_to(root, target_is_directory=True)
    else:
        directory.mkdir()
        directory.chmod(0o777)
    with pytest.raises(profile.ProfileError, match="unsafe_mirror_mount_directory"):
        profile.root_directory(directory)
