"""Exercise managed log directory ACLs with a real www-data worker and rotation."""

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

import pytest


DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
CREATORS = (
    ("bootstrap-development.sh", "/var/log/sudo-development", "0750", "adm"),
    ("apt-bootstrap.sh", "/var/log/sudo-downloads", "2750", "sudo-app"),
    ("configure-mirror-runtime.sh", "/var/log/sudo-downloads", "2750", "sudo-app"),
)


def creation_commands(name, directory, mode, group):
    source = (DEPLOY / name).read_text()
    install = f"install -d -m {mode} -o root -g {group} {directory}"
    start = source.index(install + "\n")
    following = source[start + len(install) + 1 :].splitlines()
    acl = next(line for line in following if line and not line.startswith("#"))
    assert shlex.split(acl) == ["setfacl", "--no-mask", "-m", "u:www-data:--x", directory]
    assert "setfacl" in source[:start], "Check the ACL prerequisite before changing directories"
    return install, acl


@pytest.mark.parametrize("name,directory,mode,group", CREATORS)
def test_each_creator_grants_only_named_worker_traversal(name, directory, mode, group):
    creation_commands(name, directory, mode, group)


def run(command, *, check=True):
    result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    if check:
        assert result.returncode == 0, f"Fixture command failed: {command[0]}"
    return result


def apply_creation(creator, target):
    # The CI runner has no application account. Its isolated reader group is adm;
    # no host account or group memberships are created or changed by this test.
    commands = creation_commands(*creator)
    for command in commands:
        arguments = shlex.split(command)
        arguments[-1] = str(target)
        if "-g" in arguments:
            arguments[arguments.index("-g") + 1] = "adm"
        run(arguments)


def as_worker(flag, target, *, account="www-data"):
    return run(["runuser", "-u", account, "--", "test", flag, str(target)], check=False)


def metadata(path):
    value = path.stat()
    return value.st_uid, value.st_gid, stat.S_IMODE(value.st_mode)


def acl_entries(path):
    return set(run(["getfacl", "--omit-header", "--numeric", str(path)]).stdout.splitlines())


def wait_until(predicate, message):
    deadline = time.monotonic() + 5
    while not predicate():
        assert time.monotonic() < deadline, message
        time.sleep(0.02)


def root_fixture(binary):
    import grp
    import pwd

    assert os.geteuid() == 0, "Isolated permission fixture requires root"
    for command in ("setfacl", "getfacl", "runuser", "logrotate", "install"):
        assert shutil.which(command), f"Missing fixture prerequisite: {command}"
    worker = pwd.getpwnam("www-data")
    reader_group = grp.getgrnam("adm").gr_gid
    assert reader_group not in os.getgrouplist("www-data", worker.pw_gid)
    original_groups = os.getgrouplist("www-data", worker.pw_gid)
    scratch = Path(tempfile.mkdtemp(prefix="sudo-nginx-log-acl-"))
    process = None
    launcher = None
    try:
        scratch.chmod(0o711)
        downloads = scratch / "downloads"
        development = scratch / "development"
        for directory, mode in ((downloads, 0o2750), (development, 0o750)):
            directory.mkdir(mode=mode)
            os.chown(directory, 0, reader_group)
            directory.chmod(mode)
            log = directory / ("iso.log" if directory == downloads else "access.log")
            log.touch(mode=0o640)
            os.chown(log, worker.pw_uid, reader_group)
            assert as_worker("-w", log).returncode == 1, "Negative control must deny traversal"
        for creator in CREATORS:
            directory = development if creator[1].endswith("sudo-development") else downloads
            apply_creation(creator, directory)
            assert metadata(directory) == (0, reader_group, int(creator[2], 8))
            assert f"user:{worker.pw_uid}:--x" in acl_entries(directory)
            assert "mask::r-x" in acl_entries(directory)
            assert as_worker("-x", directory).returncode == 0
            assert as_worker("-r", directory).returncode == 1
            assert as_worker("-w", directory).returncode == 1
            assert as_worker("-x", directory, account="nobody").returncode == 1
            # A previously writable named ACL stays ineffective under the
            # original r-x mask, even when this provisioning command is rerun.
            dormant = scratch / creator[0]
            dormant.mkdir()
            dormant.chmod(int(creator[2], 8))
            run(["setfacl", "-m", "u:nobody:rwx,m::r-x", str(dormant)])
            before_acl = acl_entries(dormant)
            apply_creation(creator, dormant)
            assert metadata(dormant) == (0, reader_group, int(creator[2], 8))
            assert acl_entries(dormant) == before_acl | {f"user:{worker.pw_uid}:--x"}
            assert as_worker("-w", dormant, account="nobody").returncode == 1

        apt = downloads / "apt.log"
        apt.touch(mode=0o640)
        os.chown(apt, worker.pw_uid, reader_group)
        logs = (development / "access.log", downloads / "iso.log", apt)
        for log in logs:
            assert metadata(log) == (worker.pw_uid, reader_group, 0o640)
            assert as_worker("-w", log).returncode == 0
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        log_format = re.search(
            r"^log_format sudo_development .*;$",
            (DEPLOY / "nginx-development.conf").read_text(),
            re.M,
        )[0]
        pid_file = scratch / "nginx.pid"
        config = scratch / "nginx.conf"
        config.write_text(f'''daemon off;
user www-data;
worker_processes 1;
pid "{pid_file}";
error_log "{scratch / "lifecycle.log"}" notice;
events {{ worker_connections 32; }}
http {{
    {log_format}
    server {{
        listen 127.0.0.1:{port};
        access_log "{logs[0]}" sudo_development;
        error_log /dev/null warn;
        location = /iso {{ access_log "{logs[1]}" sudo_development; return 204; }}
        location = /apt {{ access_log "{logs[2]}" sudo_development; return 204; }}
        location / {{ return 204; }}
    }}
}}
''')
        launcher = (scratch / "launcher.log").open("wb")
        process = subprocess.Popen(
            [binary, "-p", str(scratch) + "/", "-c", str(config)],
            stdout=launcher,
            stderr=subprocess.STDOUT,
        )

        def worker_has_current_logs():
            assert process.poll() is None, "Isolated Nginx exited"
            children_file = Path(f"/proc/{process.pid}/task/{process.pid}/children")
            children = children_file.read_text().split()
            expected = {log.stat().st_ino for log in logs}
            for child in children:
                status = Path(f"/proc/{child}/status").read_text()
                identity = re.search(r"^Uid:\s+(\d+)", status, re.M)
                if not identity or int(identity[1]) != worker.pw_uid:
                    continue
                observed = set()
                for descriptor in Path(f"/proc/{child}/fd").iterdir():
                    try:
                        observed.add(descriptor.stat().st_ino)
                    except FileNotFoundError:
                        pass
                if expected <= observed:
                    return True
            return False

        def requests(*, expect_logs=True):
            for path in ("/", "/iso", "/apt"):
                with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
                    connection.settimeout(3)
                    connection.sendall(
                        f"GET {path} HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n".encode()
                    )
                    assert connection.recv(4096).startswith(b"HTTP/1.1 204")
            if expect_logs:
                wait_until(
                    lambda: all(log.stat().st_size > 0 for log in logs), "Missing worker logs"
                )

        wait_until(worker_has_current_logs, "Worker cannot open the custom logs")
        requests()
        rotate = scratch / "logrotate.conf"
        development_rule = re.search(
            r"<<'LOGROTATE'\n(.*?)\nLOGROTATE\n",
            (DEPLOY / "bootstrap-development.sh").read_text(),
            re.S,
        )[1]
        rules = development_rule + (DEPLOY / "download-logrotate.conf").read_text()
        rules = (
            rules.replace("/var/log/sudo-development", str(development))
            .replace("/var/log/sudo-downloads", str(downloads))
            .replace("/run/nginx.pid", str(pid_file))
            .replace("sudo-app", "adm")
        )
        rotate.write_text(rules)
        rotate.chmod(0o600)

        def force_rotate():
            original_inodes = [log.stat().st_ino for log in logs]
            run(["logrotate", "--force", "--state", str(scratch / "rotate.state"), str(rotate)])
            assert all(log.stat().st_ino != prior for log, prior in zip(logs, original_inodes))
            assert all(metadata(log) == (worker.pw_uid, reader_group, 0o640) for log in logs)

        # Reproduce the real failure: the root master can reopen new files,
        # while its www-data worker cannot traverse the unchanged private dirs.
        for directory in (development, downloads):
            run(["setfacl", "--no-mask", "-x", "u:www-data", str(directory)])
        lifecycle = scratch / "lifecycle.log"
        offset = lifecycle.stat().st_size
        force_rotate()
        wait_until(
            lambda: all(
                f'open() "{log}" failed (13:' in lifecycle.read_text()[offset:] for log in logs
            ),
            "Negative worker control did not report the three failed reopens",
        )
        assert not worker_has_current_logs()
        requests(expect_logs=False)
        assert all(log.stat().st_size == 0 for log in logs), "Negative worker wrote a new log"
        for creator in CREATORS:
            directory = development if creator[1].endswith("sudo-development") else downloads
            apply_creation(creator, directory)
        process.send_signal(signal.SIGUSR1)
        wait_until(worker_has_current_logs, "ACL repair did not restore worker reopening")
        requests()
        for _ in range(2):
            force_rotate()
            wait_until(worker_has_current_logs, "Worker did not reopen the rotated logs")
            requests()
            for directory, mode in ((development, 0o750), (downloads, 0o2750)):
                assert metadata(directory) == (0, reader_group, mode)
                assert f"user:{worker.pw_uid}:--x" in acl_entries(directory)
                assert "mask::r-x" in acl_entries(directory)
                assert as_worker("-x", directory).returncode == 0
                assert as_worker("-r", directory).returncode == 1
                assert as_worker("-w", directory).returncode == 1
        assert all(len(line.split()) == 5 for log in logs for line in log.read_text().splitlines())
        assert os.getgrouplist("www-data", worker.pw_gid) == original_groups
        return {
            "creators": 3,
            "negative_controls": 2,
            "negative_worker_reopens": 3,
            "worker_logs": 3,
            "positive_rotations": 2,
        }
    finally:
        if process is not None and process.poll() is None:
            process.send_signal(signal.SIGQUIT)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if launcher is not None:
            launcher.close()
        shutil.rmtree(scratch)


@pytest.mark.skipif(sys.platform != "linux", reason="Actual POSIX ACL and Nginx worker need Linux")
def test_worker_logging_and_logrotate_reopen_preserve_private_directory_modes():
    binary = os.environ.get("SUDO_TEST_NGINX")
    if not binary:
        pytest.skip("Set SUDO_TEST_NGINX for the root-isolated log permission regression")
    assert Path(binary).is_absolute() and Path(binary).is_file()
    command = [sys.executable, str(Path(__file__).resolve()), "--root-fixture", binary]
    if os.geteuid() != 0:
        command = ["sudo", "-n", *command]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "creators": 3,
        "negative_controls": 2,
        "negative_worker_reopens": 3,
        "worker_logs": 3,
        "positive_rotations": 2,
    }


if __name__ == "__main__":
    assert len(sys.argv) == 3 and sys.argv[1] == "--root-fixture"
    print(json.dumps(root_fixture(sys.argv[2]), sort_keys=True))
