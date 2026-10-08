"""Disposable Debian/QEMU recovery rehearsal. Never contacts a deployed mirror.

Only explicitly selected, sanitized JSON is exported as evidence. VM images,
serial/command logs, cloud-init data, passwords and age identities stay in the
private runner temporary directory and are removed on exit.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
from observability_readiness import safe_summary as safe_activation_readiness

IMAGE_BUILD = "20261001-2618"
IMAGE_URL = (
    "https://cloud.debian.org/images/cloud/trixie/"
    + IMAGE_BUILD
    + "/debian-13-genericcloud-amd64-"
    + IMAGE_BUILD
    + ".qcow2"
)
IMAGE_SHA512 = (
    "f46f0671a6e5bdec5291ab8972bae2f10e5408c2f64a74078f11efc2f06a436a"
    "9d0313ed50e0472542eeabf780e9f7c792ac0a314c6c20507fcd9fd81b468c3d"
)
ROOT = Path(__file__).resolve().parents[1]
GUEST = "/root/recovery-ci"
GUEST_ROOT_GIB = 20
RUNNER_MIN_FREE_BYTES = 18 * 1024**3


class HarnessFailure(RuntimeError):
    """Only allowlisted, credential-free fields may reach the evidence report."""

    def __init__(self, reason, exit_code=None, *, phase=None, diagnostic=None):
        super().__init__(reason + (f"_{exit_code}" if exit_code is not None else ""))
        self.details = {"reason": reason}
        if exit_code is not None:
            self.details["exit_code"] = int(exit_code)
        if phase is not None:
            self.details["phase"] = phase
        if diagnostic:
            self.details.update(diagnostic)


def safe_transport_diagnostic(value):
    if not isinstance(value, dict) or value.get("endpoint") not in {
        "grafana",
        "prometheus",
        "node-exporter",
        "platform-https",
        "platform-http",
    }:
        return {}
    result = {"endpoint": value["endpoint"]}
    if value.get("error_type") in {
        "TimeoutError",
        "ConnectionRefusedError",
        "ConnectionResetError",
        "OSError",
        "gaierror",
        "str",
    }:
        result["error_type"] = value["error_type"]
    if type(value.get("errno")) is int and 0 <= value["errno"] <= 65535:
        result["errno"] = value["errno"]
    return result


def safe_readiness_diagnostic(value):
    if not isinstance(value, dict):
        return {}
    labels = {"prometheus", "node-exporter", "grafana"}
    result = {"attempts": {}, "last": {}, "units": {}}
    if isinstance(value.get("attempts"), dict):
        result["attempts"] = {
            label: count
            for label, count in value["attempts"].items()
            if label in labels and type(count) is int and 0 <= count <= 1000
        }
    if isinstance(value.get("last"), dict):
        for label, last in value["last"].items():
            if label not in labels or not isinstance(last, dict):
                continue
            selected = safe_transport_diagnostic(last)
            if type(last.get("http_status")) is int and 100 <= last["http_status"] <= 599:
                selected["http_status"] = last["http_status"]
            if last.get("reason") in {
                "unhealthy_readiness_response",
                "readiness_timeout_or_invalid_json",
                "diagnostic_unavailable",
            }:
                selected["reason"] = last["reason"]
            if selected:
                result["last"][label] = selected
    enums = {
        "ActiveState": {
            "active",
            "inactive",
            "failed",
            "activating",
            "deactivating",
            "reloading",
            "maintenance",
        },
        "SubState": {
            "running",
            "dead",
            "failed",
            "start",
            "start-pre",
            "start-post",
            "auto-restart",
            "stop",
            "stop-sigterm",
            "stop-sigkill",
        },
        "Result": {
            "success",
            "exit-code",
            "signal",
            "timeout",
            "core-dump",
            "watchdog",
            "start-limit-hit",
            "resources",
            "protocol",
            "assert",
            "condition",
            "oom-kill",
        },
    }
    if isinstance(value.get("units"), dict):
        for name, fields in value["units"].items():
            if name not in {
                "prometheus.service",
                "prometheus-node-exporter.service",
                "grafana-server.service",
            } or not isinstance(fields, dict):
                continue
            selected = {
                field: val
                for field, val in fields.items()
                if field in enums and isinstance(val, str) and val in enums[field]
            }
            if isinstance(fields.get("query_result"), str) and fields["query_result"] in {
                "ok",
                "nonzero_exit",
                "timeout",
                "unavailable",
            }:
                selected["query_result"] = fields["query_result"]
            code = fields.get("ExecMainStatus")
            if (
                isinstance(code, str)
                and re.fullmatch(r"[0-9]{1,3}", code)
                and 0 <= int(code) <= 255
            ):
                selected["ExecMainStatus"] = code
            restarts = fields.get("NRestarts")
            if (
                isinstance(restarts, str)
                and re.fullmatch(r"[0-9]{1,7}", restarts)
                and int(restarts) <= 1000000
            ):
                selected["NRestarts"] = restarts
            for field, limit in (
                ("MemoryCurrent", 64 * 1024**3),
                ("MemoryPeak", 64 * 1024**3),
                ("ExecMainStartAgeSeconds", 365 * 86400),
            ):
                if type(fields.get(field)) is int and 0 <= fields[field] <= limit:
                    selected[field] = fields[field]
            events = fields.get("memory_events")
            if isinstance(events, dict) and all(
                type(events.get(field)) is int and 0 <= events[field] <= 1000000
                for field in ("oom", "oom_kill")
            ):
                selected["memory_events"] = {field: events[field] for field in ("oom", "oom_kill")}
            result["units"][name] = selected
    return result


def safe_bootstrap_diagnostic(value):
    if (
        not isinstance(value, dict)
        or not isinstance(value.get("outcome"), str)
        or value.get("outcome") not in {"nonzero_exit", "timeout"}
        or value.get("snapshot_after_failure") is not True
        or value.get("http_status_only") is not True
    ):
        return {}
    result = {
        "outcome": value["outcome"],
        "snapshot_after_failure": True,
        "http_status_only": True,
    }
    if value.get("readiness_method") == "resident_deadline":
        result["readiness_method"] = "resident_deadline"
    if type(value.get("exit_code")) is int and 1 <= value["exit_code"] <= 255:
        result["exit_code"] = value["exit_code"]
    if (
        value["outcome"] == "nonzero_exit"
        and "exit_code" in result
        and isinstance(value.get("phase"), str)
        and value.get("phase")
        in {
            "arguments",
            "profile_guard",
            "prerequisites",
            "lock",
            "storage",
            "credentials",
            "units",
            "prometheus_config",
            "service_start",
            "http_readiness",
            "listeners",
            "grafana_verification",
        }
        and type(value.get("attempt")) is int
        and 0 <= value["attempt"] <= 45
    ):
        result.update(phase=value["phase"], attempt=value["attempt"])
    return result


def safe_guest_diagnostic(stdout, stderr):
    diagnostic = {}
    markers = re.findall(
        rb"^SUDO_CI_DIAGNOSTIC phase=([a-z_]{1,48}) line=([0-9]{1,6}) exit=([0-9]{1,3})$",
        stderr,
        re.MULTILINE,
    )
    if markers:
        phase, line, code = markers[-1]
        diagnostic.update(
            guest_phase=phase.decode(), guest_script_line=int(line), guest_exit_code=int(code)
        )
    if len(stdout) < 16384:
        try:
            value = json.loads(stdout)
            if (
                isinstance(value, dict)
                and value.get("result") == "failed"
                and isinstance(value.get("reason"), str)
                and (
                    re.fullmatch("[a-z_]{1,96}", value["reason"])
                    or re.fullmatch(
                        "tls_certificate_verification_failed_[0-9]{1,4}", value["reason"]
                    )
                )
            ):
                diagnostic["guest_reason"] = value["reason"]
                if isinstance(value.get("error_type"), str) and re.fullmatch(
                    "[A-Za-z_]{1,64}", value["error_type"]
                ):
                    diagnostic["guest_error_type"] = value["error_type"]
                if type(value.get("script_line")) is int and 1 <= value["script_line"] <= 10000:
                    diagnostic["guest_script_line"] = value["script_line"]
                transport = safe_transport_diagnostic(value.get("transport"))
                if transport:
                    diagnostic["guest_transport"] = transport
                if "readiness" in value:
                    readiness = safe_readiness_diagnostic(value["readiness"])
                    if readiness:
                        diagnostic["guest_readiness"] = readiness
                bootstrap = safe_bootstrap_diagnostic(value.get("bootstrap"))
                if bootstrap:
                    diagnostic["guest_bootstrap"] = bootstrap
                activation = safe_activation_readiness(value.get("activation_readiness"))
                if activation:
                    diagnostic["guest_activation_readiness"] = activation
                storage = value.get("storage")
                if isinstance(storage, dict) and storage.get("image") in ("iso", "apt", "metrics"):
                    fields = ("expected_bytes", "logical_bytes", "allocated_bytes")
                    if all(
                        type(storage.get(key)) is int and 0 <= storage[key] <= 64 * 1024**3
                        for key in fields
                    ):
                        diagnostic["guest_storage"] = {
                            "image": storage["image"],
                            **{key: storage[key] for key in fields},
                        }
        except (ValueError, UnicodeError):
            pass
    return diagnostic


def utc():
    return datetime.now(timezone.utc).isoformat()


def private_write(path: Path, content: str | bytes):
    with path.open("xb") as stream:
        os.chmod(path, 0o600)
        stream.write(content.encode() if isinstance(content, str) else content)


def command(arguments, *, input=None, timeout=120, check=True):
    result = subprocess.run(arguments, input=input, capture_output=True, timeout=timeout)
    if check and result.returncode:
        # Arguments and child output may contain private material; do not echo.
        raise HarnessFailure("subprocess_failed", result.returncode)
    return result


def free_ports():
    # Keep both reservations alive together so the OS cannot return the first
    # released port again for the second forward. QEMU binds after release.
    with socket.socket() as ssh, socket.socket() as https:
        ssh.bind(("127.0.0.1", 0))
        https.bind(("127.0.0.1", 0))
        return ssh.getsockname()[1], https.getsockname()[1]


def safe_qemu_diagnostic(stderr):
    # QEMU messages can include private workspace paths. Only fixed categories
    # escape the private runner directory, never the matching message itself.
    patterns = (
        (b"host forwarding rule", "host_forward_failed"),
        (b"address already in use", "host_port_in_use"),
        (b"failed to get", "image_lock_failed"),
        (b"cannot allocate memory", "memory_allocation_failed"),
        (b"no space left on device", "storage_exhausted"),
        (b"failed to initialize kvm", "kvm_initialization_failed"),
        (b"could not access kvm", "kvm_access_failed"),
        (b"permission denied", "permission_denied"),
        (b"no such file or directory", "required_file_missing"),
        (b"could not open", "required_file_open_failed"),
    )
    lowered = stderr[:65536].lower()
    for pattern, reason in patterns:
        if pattern in lowered:
            diagnostic = {"qemu_reason": reason}
            if reason == "kvm_initialization_failed":
                categories = {
                    b"permission denied": "permission_denied",
                    b"operation not permitted": "operation_not_permitted",
                    b"device or resource busy": "device_busy",
                    b"invalid argument": "invalid_argument",
                    b"operation not supported": "not_supported",
                    b"not supported": "not_supported",
                }
                lines = lowered.split(b"\n")
                # A capped read may end mid-message; never classify its tail.
                if len(lowered) == 65536:
                    lines.pop()
                for line in lines:
                    line = line.removesuffix(b"\r").removeprefix(b"qemu-system-x86_64: ")
                    prefix = b"failed to initialize kvm: "
                    if line.startswith(prefix):
                        category = categories.get(line[len(prefix) :])
                        if category:
                            diagnostic["qemu_kvm_category"] = category
                            break
            return diagnostic
    return {"qemu_reason": "unclassified_startup_error"}


class Rehearsal:
    def __init__(self, evidence: Path, private: Path):
        self.private = private
        self.evidence = evidence
        self.report = {
            "format": 1,
            "started_at": utc(),
            "profile": "ci-reduced",
            "result": "running",
            "stages": [],
            "scope": "QEMU A to encrypted runner backup to new QEMU B; application state, native APT, one official ISO refill and private monitoring recovery",
            "limitations": [
                "Not a production or original 1GiB VPS capacity test.",
                "Temporary per-VM CA certificates; no ACME or historical TLS-key recovery.",
                "Cached packages and published ISO bytes are not backed up; missing content must be revalidated and downloaded.",
                "Fixture jobs and alerts test recovery semantics; they are not upstream synchronization evidence.",
                "The additional real refill covers Debian 13 APT and one Ubuntu 22.04 server ISO, not every catalog release.",
                "The 4GiB ISO, 1GiB APT and 512MiB metrics filesystems are reduced CI budgets, not production capacity.",
            ],
        }

    def save(self):
        target = self.evidence / "recovery-result.json"
        target.write_text(json.dumps(self.report, indent=2) + "\n")

    @contextmanager
    def stage(self, name):
        row = {"name": name, "started_at": utc(), "result": "running"}
        self.report["stages"].append(row)
        self.save()
        start = time.monotonic()
        print(json.dumps({"stage": name, "status": "started"}), flush=True)
        try:
            yield row
            row["result"] = "passed"
        except BaseException as error:
            row["result"] = "failed"
            row["error_type"] = type(error).__name__
            if isinstance(error, HarnessFailure):
                row["diagnostic"] = error.details
            self.report["result"] = "failed"
            raise
        finally:
            row["duration_seconds"] = round(time.monotonic() - start, 3)
            row["finished_at"] = utc()
            self.save()
            print(json.dumps({"stage": name, "status": row["result"]}), flush=True)


class Guest:
    def __init__(self, name, work, base, key, accelerator):
        self.name, self.work, self.key = name, work / name, key
        self.work.mkdir(mode=0o700)
        self.port, self.https_port = free_ports()
        self.image, self.seed = self.work / "root.qcow2", self.work / "seed.img"
        self.process = None
        self.log_index = 0
        host_key = self.work / "host-key"
        command(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)])
        private_write(
            self.work / "known_hosts",
            f"[127.0.0.1]:{self.port} " + host_key.with_suffix(".pub").read_text(),
        )
        config = {
            "hostname": "sudo-recovery-" + name.lower(),
            # Guest setup owns the loopback-only HTTPS pin. Cloud-init must not
            # regenerate /etc/hosts and remove it on reboot or power recovery.
            "manage_etc_hosts": False,
            "disable_root": False,
            "ssh_pwauth": False,
            "users": [
                {
                    "name": "root",
                    "lock_passwd": True,
                    "ssh_authorized_keys": [key.with_suffix(".pub").read_text().strip()],
                }
            ],
            # ssh_keys suppresses generation itself. An empty
            # ssh_genkeytypes array violates cloud-init 25.1's minItems=1.
            "ssh_deletekeys": True,
            "ssh_keys": {
                "ed25519_private": host_key.read_text(),
                "ed25519_public": host_key.with_suffix(".pub").read_text().strip(),
            },
        }
        private_write(self.work / "user-data", "#cloud-config\n" + json.dumps(config))
        private_write(
            self.work / "meta-data",
            json.dumps(
                {
                    "instance-id": "sudo-recovery-" + secrets.token_hex(12),
                    "local-hostname": "sudo-recovery-" + name.lower(),
                }
            ),
        )
        command(
            [
                "cloud-localds",
                str(self.seed),
                str(self.work / "user-data"),
                str(self.work / "meta-data"),
            ]
        )
        command(
            [
                "qemu-img",
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(base),
                str(self.image),
                f"{GUEST_ROOT_GIB}G",
            ]
        )
        args = [
            "qemu-system-x86_64",
            "-machine",
            "q35",
            "-accel",
            accelerator,
            "-cpu",
            "host" if accelerator == "kvm" else "max",
            "-smp",
            "2",
            "-m",
            "2048",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "file:" + str(self.work / "serial.log"),
            "-drive",
            f"file={self.image},if=virtio,format=qcow2",
            "-drive",
            f"file={self.seed},if=virtio,format=raw,readonly=on",
            "-netdev",
            f"user,id=net0,hostfwd=tcp:127.0.0.1:{self.port}-:22,hostfwd=tcp:127.0.0.1:{self.https_port}-:443",
            "-device",
            "virtio-net-pci,netdev=net0",
        ]
        self.qemu_args = args
        self.launch()

    def launch(self):
        require_stopped = self.process is None or self.process.poll() is not None
        if not require_stopped:
            raise RuntimeError("cannot_launch_over_running_guest")
        self.process = subprocess.Popen(
            self.qemu_args, stdout=subprocess.DEVNULL, stderr=(self.work / "qemu.stderr").open("ab")
        )

    def power_cycle(self):
        """Kill this actual VM process; boot the exact same overlay and seed."""
        if self.process is None or self.process.poll() is not None:
            raise RuntimeError("power_cycle_requires_running_guest")
        self.process.kill()
        self.process.wait(timeout=30)
        self.launch()

    def ssh(self):
        return [
            "ssh",
            "-p",
            str(self.port),
            "-i",
            str(self.key),
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=4",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "HostKeyAlgorithms=ssh-ed25519",
            "-o",
            "UserKnownHostsFile=" + str(self.work / "known_hosts"),
            "root@127.0.0.1",
        ]

    def execute(self, args, *, input=None, timeout=180, check=True, phase="guest_command"):
        result = command([*self.ssh(), shlex.join(args)], input=input, timeout=timeout, check=False)
        self.log_index += 1
        private_write(self.work / f"command-{self.log_index}.stdout", result.stdout)
        private_write(self.work / f"command-{self.log_index}.stderr", result.stderr)
        if check and result.returncode:
            raise HarnessFailure(
                "guest_command_failed",
                result.returncode,
                phase=phase,
                diagnostic=safe_guest_diagnostic(result.stdout, result.stderr),
            )
        return result

    def wait(self, timeout=900):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                with (self.work / "qemu.stderr").open("rb") as log:
                    diagnostic = safe_qemu_diagnostic(log.read(65536))
                raise HarnessFailure(
                    "guest_exited_before_ssh",
                    self.process.returncode,
                    phase="qemu_boot",
                    diagnostic=diagnostic,
                )
            try:
                result = self.execute(["true"], timeout=10, check=False)
                if result.returncode == 0:
                    self.execute(
                        ["cloud-init", "status", "--wait"], timeout=900, phase="cloud_init_status"
                    )
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(3)
        raise TimeoutError("guest_boot_timeout")

    def copy_to(self, local, remote):
        self.execute(
            ["bash", "-c", "umask 077; cat > " + shlex.quote(remote)],
            input=Path(local).read_bytes(),
            phase="copy_to_guest",
        )

    def copy_from(self, remote, local):
        result = self.execute(["cat", remote])
        private_write(Path(local), result.stdout)

    def json(self, args, **kwargs):
        return json.loads(self.execute(args, **kwargs).stdout)

    def fixture(self, operation):
        return self.json(
            [
                "/opt/sudo/current/.venv/bin/python",
                GUEST + "/source/scripts/ci_recovery_fixture.py",
                operation,
                "--expected",
                GUEST + "/expected.json",
            ],
            phase="fixture_" + operation.replace("-", "_"),
        )

    def platform(self, operation, commit, *, timeout=1800):
        return self.json(
            [
                "/opt/sudo/current/.venv/bin/python",
                GUEST + "/source/scripts/ci_recovery_platform.py",
                operation,
                "--commit",
                commit,
            ],
            timeout=timeout,
            phase="platform_" + operation.replace("-", "_"),
        )

    def management(self, operation, commit):
        return self.json(
            [
                "bash",
                GUEST + "/source/scripts/ci_recovery_guest.sh",
                "management-" + operation,
                commit,
            ],
            timeout=120,
            phase="management_" + operation,
        )

    def wait_api(self):
        for _ in range(40):
            if (
                self.execute(
                    [
                        "curl",
                        "--fail",
                        "--silent",
                        "--max-time",
                        "3",
                        "http://127.0.0.1:8000/readyz",
                    ],
                    check=False,
                ).returncode
                == 0
            ):
                return
            time.sleep(1)
        raise TimeoutError("restored_api_readiness_timeout")

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)

    def destroy(self):
        self.stop()
        # This path was created by this instance inside its private tempfile.
        if self.work.parent.name.startswith("sudo-recovery-") and self.work.name in ("A", "B"):
            shutil.rmtree(self.work)
        else:
            raise RuntimeError("unexpected_guest_cleanup_path")


def make_source(output):
    names = (
        command(["git", "-C", str(ROOT), "ls-files", "deploy", "scripts"])
        .stdout.decode()
        .splitlines()
    )
    with tarfile.open(output, "w:gz") as archive:
        for name in names:
            path = ROOT / name
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(ROOT):
                raise ValueError("unsafe_source_file")
            archive.add(path, arcname=name, recursive=False)


def prepare(guest, archive, artifact, commit, password):
    guest.wait()
    guest.execute(["mkdir", "-p", GUEST + "/source"])
    guest.copy_to(archive, GUEST + "/source.tar.gz")
    guest.execute(
        ["tar", "-xzf", GUEST + "/source.tar.gz", "-C", GUEST + "/source", "--no-same-owner"]
    )
    guest.copy_to(artifact, GUEST + "/release.tar.gz")
    private_input = json.dumps({"username": "kevin", "password": password}).encode()
    guest.execute(["bash", "-c", "umask 077; cat > " + GUEST + "/auth.json"], input=private_input)
    guest.execute(
        ["bash", GUEST + "/source/scripts/ci_recovery_guest.sh", "setup", commit],
        timeout=2400,
        phase="guest_setup",
    )
    configured = guest.platform("configure", commit, timeout=2400)
    identity = guest.json(
        [
            "/opt/sudo/current/.venv/bin/python",
            GUEST + "/source/scripts/ci_recovery_fixture.py",
            "identity",
            "--expected",
            GUEST + "/expected.json",
        ]
    )
    identity["configured_platform"] = configured
    return identity


def prepare_guest(
    name,
    work,
    base,
    key,
    accelerator,
    allow_fallback,
    guests,
    archive,
    artifact,
    commit,
    password,
    stage,
):
    """Auto may use TCG when hosted nested KVM cannot initialize a fresh VM."""
    attempts = stage["boot_attempts"] = []
    choices = [accelerator, "tcg"] if accelerator == "kvm" and allow_fallback else [accelerator]
    for selected in choices:
        guest = Guest(name, work, base, key, selected)
        guests.append(guest)
        try:
            identity = prepare(guest, archive, artifact, commit, password)
        except HarnessFailure as error:
            # Never retry application/SSH failures or a VM that reached startup.
            # Explicit KVM requests fail rather than silently changing engines.
            fallback = (
                selected == "kvm"
                and allow_fallback
                and error.details.get("reason") == "guest_exited_before_ssh"
                and error.details.get("qemu_reason")
                in ("kvm_initialization_failed", "kvm_access_failed")
            )
            attempts.append(
                {"accelerator": selected, "result": "failed", "diagnostic": error.details}
            )
            if not fallback:
                raise
            guest.destroy()
            continue
        attempts.append({"accelerator": selected, "result": "passed"})
        stage.update(accelerator=selected, guest=identity)
        return guest
    raise RuntimeError("guest_boot_attempts_exhausted")


def https_check(guest, password, work, commit):
    ca = work / ("ca-" + guest.name + ".pem")
    if not ca.exists():
        guest.copy_from("/root/recovery-ci/tls/ca.pem", ca)
    # curl reads Basic credentials from stdin configuration, never process argv.
    args = [
        "curl",
        "--silent",
        "--show-error",
        "--max-time",
        "30",
        "--noproxy",
        "*",
        "--cacert",
        str(ca),
        "--connect-to",
        f"dev.sudo.kevin.moe:443:127.0.0.1:{guest.https_port}",
    ]
    unauth = command(
        [
            *args,
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "https://dev.sudo.kevin.moe/api/v1/status",
        ]
    ).stdout.decode()
    if unauth != "401":
        raise RuntimeError("https_authentication_boundary_failed")
    value = json.loads(
        command(
            [*args, "--fail", "--config", "-", "https://dev.sudo.kevin.moe/api/v1/status"],
            input=('user = "kevin:' + password + '"\n').encode(),
        ).stdout
    )
    assert (
        value["version"]["commit"] == commit
        and len(value["packages"]) == 6
        and len(value["releases"]) == 9
    )
    return {
        "tls_verified_with_temporary_ca": True,
        "unauthenticated_status": 401,
        "authenticated_status": 200,
        "package_count": 6,
        "release_count": 9,
        "version_commit_matches": True,
    }


def negative_restore_checks(guest, work, commit, cipher_hash):
    """Wrong key and modified ciphertext must fail in real age inside guest B."""
    snapshot_code = (
        "import hashlib,json,sys; from pathlib import Path; "
        "sys.path.insert(0,'/root/recovery-ci/source/scripts'); import recovery_bundle as r; "
        "state={name:hashlib.sha256(Path(e.path).read_bytes()).hexdigest() "
        "for name,e in r.ENTRIES.items() if name!='state.sqlite3' and Path(e.path).exists()}; "
        "Path('/root/recovery-ci/negative-state.json').write_text(json.dumps(state)); "
        "assert not r.DATABASE.exists()"
    )
    guest.execute(["python3", "-c", snapshot_code])
    wrong_key = work / "wrong-age-identity"
    command(["age-keygen", "-o", str(wrong_key)])
    os.chmod(wrong_key, 0o600)
    guest.copy_to(wrong_key, GUEST + "/wrong-age-identity")
    altered = bytearray((work / "backup.age").read_bytes())
    if len(altered) < 256:
        raise RuntimeError("encrypted_fixture_unexpectedly_short")
    altered[-1] ^= 1
    private_write(work / "tampered.age", bytes(altered))
    guest.copy_to(work / "tampered.age", GUEST + "/tampered.age")
    cases = [
        ("wrong_identity", "wrong-age-identity", "backup.age", cipher_hash),
        # Recompute the transport digest so the age authentication layer,
        # not merely the outer download checksum, must reject the change.
        (
            "tampered_ciphertext",
            "age-identity",
            "tampered.age",
            hashlib.sha256(altered).hexdigest(),
        ),
    ]
    evidence = []
    for name, key, bundle, digest in cases:
        result = guest.execute(
            [
                "python3",
                GUEST + "/source/scripts/recovery_bundle.py",
                "restore",
                "--profile",
                "ci-reduced",
                "--expected-commit",
                commit,
                "--expected-sha256",
                digest,
                "--identity",
                GUEST + "/" + key,
                "--bundle",
                GUEST + "/" + bundle,
                "--confirm-empty-state",
            ],
            check=False,
        )
        response = json.loads(result.stdout)
        if result.returncode != 1 or response != {
            "operation": "restore",
            "result": "failed",
            "reason": "age_operation_failed",
        }:
            raise RuntimeError("negative_restore_did_not_fail_at_age")
        guest.execute(
            [
                "python3",
                "-c",
                "import hashlib,json,sys; from pathlib import Path; "
                "sys.path.insert(0,'/root/recovery-ci/source/scripts'); import recovery_bundle as r; "
                "expected=json.loads(Path('/root/recovery-ci/negative-state.json').read_text()); "
                "actual={name:hashlib.sha256(Path(e.path).read_bytes()).hexdigest() "
                "for name,e in r.ENTRIES.items() if name!='state.sqlite3' and Path(e.path).exists()}; "
                "assert actual==expected; assert not r.DATABASE.exists(); "
                "assert not (r.BASE/'incomplete').exists(); assert not (r.BASE/'pending').exists(); "
                "assert not any(r.unit_states(r.RESTORE_UNITS).values())",
            ]
        )
        evidence.append(
            {
                "case": name,
                "rejected_by_real_age": True,
                "destination_database_absent": True,
                "allowlisted_configuration_unchanged": True,
                "services_stopped": True,
            }
        )
    guest.execute(
        [
            "rm",
            "-f",
            GUEST + "/wrong-age-identity",
            GUEST + "/tampered.age",
            GUEST + "/negative-state.json",
        ]
    )
    return evidence


def run(args):
    if sys.platform != "linux" or os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("run_only_on_disposable_linux_GitHub_Actions_runner")
    if not re.fullmatch("[0-9a-f]{40}", args.commit):
        raise ValueError("full_commit_required")
    if (
        command(["git", "-C", str(ROOT), "rev-parse", "HEAD"]).stdout.decode().strip()
        != args.commit
    ):
        raise ValueError("source_commit_mismatch")
    artifact = args.artifact.resolve(strict=True)
    args.evidence_dir.mkdir(parents=True, exist_ok=False)
    os.umask(0o077)
    guests = []
    with tempfile.TemporaryDirectory(
        prefix="sudo-recovery-", dir=os.environ["RUNNER_TEMP"]
    ) as temporary:
        work = Path(temporary)
        rehearsal = Rehearsal(args.evidence_dir, work)
        try:
            with rehearsal.stage("runner_preflight") as stage:
                for binary in (
                    "qemu-system-x86_64",
                    "qemu-img",
                    "cloud-localds",
                    "ssh",
                    "ssh-keygen",
                    "age-keygen",
                    "curl",
                ):
                    if not shutil.which(binary):
                        raise RuntimeError("missing_runner_dependency")
                free = shutil.disk_usage(work).free
                if free < RUNNER_MIN_FREE_BYTES:
                    raise RuntimeError("runner_requires_18GiB_free")
                accelerator = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
                if args.acceleration != "auto":
                    if args.acceleration == "kvm" and accelerator != "kvm":
                        raise RuntimeError("requested_kvm_unavailable")
                    accelerator = args.acceleration
                stage.update(
                    accelerator=accelerator,
                    runner_free_bytes=free,
                    guest_ram_mib=2048,
                    guest_vcpus=2,
                    guest_root_virtual_gib=GUEST_ROOT_GIB,
                    guest_iso_filesystem_mib=4096,
                    guest_apt_filesystem_mib=1024,
                    guest_metrics_filesystem_mib=512,
                    guest_system_reserve_gib=2,
                )
                rehearsal.report["commit"] = args.commit
                rehearsal.report["release_archive_sha256"] = hashlib.file_digest(
                    artifact.open("rb"), "sha256"
                ).hexdigest()
            with rehearsal.stage("official_pinned_cloud_image") as stage:
                base = work / "base.qcow2"
                digest = hashlib.sha512()
                with (
                    urllib.request.urlopen(IMAGE_URL, timeout=60) as response,
                    base.open("xb") as target,
                ):
                    if not response.url.startswith("https://"):
                        raise RuntimeError("image_download_must_use_https")
                    while data := response.read(1024**2):
                        digest.update(data)
                        target.write(data)
                if digest.hexdigest() != IMAGE_SHA512:
                    raise RuntimeError("official_image_checksum_mismatch")
                os.chmod(base, 0o444)
                stage.update(url=IMAGE_URL, sha512=IMAGE_SHA512, checksum_verified=True)
            key = work / "ssh-key"
            command(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)])
            identity = work / "age-identity"
            command(["age-keygen", "-o", str(identity)])
            os.chmod(identity, 0o600)
            recipient = command(["age-keygen", "-y", str(identity)]).stdout.decode().strip()
            archive = work / "source.tar.gz"
            make_source(archive)
            password = secrets.token_urlsafe(32)
            with rehearsal.stage("guest_A_real_systemd_setup") as stage:
                a = prepare_guest(
                    "A",
                    work,
                    base,
                    key,
                    accelerator,
                    args.acceleration == "auto",
                    guests,
                    archive,
                    artifact,
                    args.commit,
                    password,
                    stage,
                )
                stage["https"] = https_check(a, password, work, args.commit)
                a_boot = stage["guest"]["boot_id"]
            with rehearsal.stage("guest_A_real_private_monitoring_before_export") as stage:
                stage["platform"] = a.platform("activate-source", args.commit)
                stage["management"] = a.management("fixture", args.commit)
            with rehearsal.stage("guest_A_fixture_and_encrypted_export") as stage:
                stage["fixture"] = a.fixture("seed")
                a.copy_from(GUEST + "/expected.json", work / "expected.json")
                exported = a.json(
                    [
                        "python3",
                        GUEST + "/source/scripts/recovery_bundle.py",
                        "export",
                        "--profile",
                        "ci-reduced",
                        "--commit",
                        args.commit,
                        "--recipient",
                        recipient,
                        "--output",
                        GUEST + "/backup.age",
                    ]
                )
                a.copy_from(GUEST + "/backup.age", work / "backup.age")
                cipher_hash = hashlib.file_digest(
                    (work / "backup.age").open("rb"), "sha256"
                ).hexdigest()
                if exported["sha256"] != cipher_hash:
                    raise RuntimeError("encrypted_backup_transfer_hash_mismatch")
                stage.update(
                    export=exported,
                    encrypted_backup_sha256=cipher_hash,
                    api_resumed=a.execute(
                        ["systemctl", "is-active", "--quiet", "sudo-api.service"], check=False
                    ).returncode
                    == 0,
                )
                if not stage["api_resumed"]:
                    raise RuntimeError("export_did_not_resume_original_api")
            with rehearsal.stage("destroy_guest_A") as stage:
                a.destroy()
                stage.update(
                    process_exited=a.process.poll() is not None,
                    overlay_removed=not a.image.exists(),
                )
                assert stage["process_exited"] and stage["overlay_removed"]
            with rehearsal.stage("guest_B_clean_real_systemd_setup") as stage:
                b = prepare_guest(
                    "B",
                    work,
                    base,
                    key,
                    accelerator,
                    args.acceleration == "auto",
                    guests,
                    archive,
                    artifact,
                    args.commit,
                    secrets.token_urlsafe(32),
                    stage,
                )
                if stage["guest"]["boot_id"] == a_boot:
                    raise RuntimeError("new_guest_identity_not_independent")
                stage["platform_before_restore"] = b.platform("verify-unstarted", args.commit)
            with rehearsal.stage("guest_B_reject_invalid_encrypted_backups") as stage:
                for local, remote in [
                    ("backup.age", "backup.age"),
                    ("age-identity", "age-identity"),
                    ("expected.json", "expected.json"),
                ]:
                    b.copy_to(work / local, GUEST + "/" + remote)
                b.execute(
                    [
                        "bash",
                        GUEST + "/source/scripts/ci_recovery_guest.sh",
                        "prepare-restore",
                        args.commit,
                    ]
                )
                stage["negative_cases"] = negative_restore_checks(b, work, args.commit, cipher_hash)
            with rehearsal.stage("guest_B_restore_and_validate_stopped_state") as stage:
                stage["restore"] = b.json(
                    [
                        "python3",
                        GUEST + "/source/scripts/recovery_bundle.py",
                        "restore",
                        "--profile",
                        "ci-reduced",
                        "--expected-commit",
                        args.commit,
                        "--expected-sha256",
                        cipher_hash,
                        "--identity",
                        GUEST + "/age-identity",
                        "--bundle",
                        GUEST + "/backup.age",
                        "--confirm-empty-state",
                    ]
                )
                stage["fixture"] = b.fixture("check-restored")
                stage["stopped_units"] = b.json(
                    [
                        "python3",
                        "-c",
                        "import json,sys; sys.path.insert(0,'/root/recovery-ci/source/scripts'); "
                        "import recovery_bundle as r; states=r.unit_states(r.RESTORE_UNITS); "
                        "assert not any(states.values()); print(json.dumps(states))",
                    ],
                    phase="restore_stopped_units",
                )
                b.execute(["rm", "-f", GUEST + "/age-identity"])
            with rehearsal.stage("guest_B_reconcile_and_serve") as stage:
                stage["management"] = b.management("activate", args.commit)
                b.execute(
                    [
                        "bash",
                        GUEST + "/source/scripts/ci_recovery_guest.sh",
                        "activate",
                        args.commit,
                    ]
                )
                b.wait_api()
                stage["fixture"] = b.fixture("check-running")
                stage["https"] = https_check(b, password, work, args.commit)
            with rehearsal.stage("guest_B_reboot_and_verify") as stage:
                old_boot = b.execute(["cat", "/proc/sys/kernel/random/boot_id"]).stdout.strip()
                b.execute(["systemctl", "reboot"], check=False)
                time.sleep(8)
                b.wait()
                new_boot = b.execute(["cat", "/proc/sys/kernel/random/boot_id"]).stdout.strip()
                if old_boot == new_boot:
                    raise RuntimeError("guest_reboot_not_observed")
                # /run is intentionally volatile. Reassert the same disposable
                # guest marker after reboot, before invoking the guarded checker.
                b.execute(
                    [
                        "python3",
                        "-c",
                        'from pathlib import Path; p=Path(\'/run/sudo-recovery-ci.json\'); p.write_text(\'{"profile":"ci-reduced","format":1}\'); p.chmod(0o600)',
                    ]
                )
                b.wait_api()
                stage["boot_changed"] = True
                stage["management"] = b.management("check", args.commit)
                stage["fixture"] = b.fixture("check-running")
                stage["https"] = https_check(b, password, work, args.commit)
            with rehearsal.stage("guest_B_active_iso_transfer_power_interruption") as stage:
                script = [
                    "/opt/sudo/current/.venv/bin/python",
                    GUEST + "/source/scripts/ci_iso_interruption.py",
                ]
                stage["before"] = b.json(
                    [*script, "start"], timeout=1200, phase="iso_interruption_start"
                )
                b.power_cycle()
                stage["interruption"] = "qemu_process_sigkill_same_overlay"
                b.wait()
                b.execute(
                    [
                        "python3",
                        "-c",
                        'from pathlib import Path; p=Path(\'/run/sudo-recovery-ci.json\'); p.write_text(\'{"profile":"ci-reduced","format":1}\'); p.chmod(0o600)',
                    ]
                )
                stage["after"] = b.json(
                    [*script, "finish"], timeout=1200, phase="iso_interruption_finish"
                )
                b.wait_api()
                stage["restored_application_unchanged"] = b.fixture("check-running")
                stage["https"] = https_check(b, password, work, args.commit)
            with rehearsal.stage("guest_B_restore_native_package_delivery") as stage:
                # B's initial login differs from A. The restored htpasswd is A's;
                # update only the private test client, never the server hash.
                b.execute(
                    ["bash", "-c", "umask 077; cat > " + GUEST + "/auth.json"],
                    input=json.dumps({"username": "kevin", "password": password}).encode(),
                )
                stage["platform"] = b.platform("packages", args.commit)
            with rehearsal.stage("guest_B_refill_one_official_verified_iso") as stage:
                stage["platform"] = b.platform("iso", args.commit, timeout=3600)
            with rehearsal.stage("guest_B_restore_private_monitoring_last") as stage:
                stage["platform"] = b.platform("monitoring", args.commit)
            with rehearsal.stage("guest_B_full_platform_reboot_and_verify") as stage:
                old_boot = b.execute(["cat", "/proc/sys/kernel/random/boot_id"]).stdout.strip()
                b.execute(["systemctl", "reboot"], check=False)
                time.sleep(8)
                b.wait()
                new_boot = b.execute(["cat", "/proc/sys/kernel/random/boot_id"]).stdout.strip()
                if old_boot == new_boot:
                    raise RuntimeError("full_platform_reboot_not_observed")
                b.execute(
                    [
                        "python3",
                        "-c",
                        'from pathlib import Path; p=Path(\'/run/sudo-recovery-ci.json\'); p.write_text(\'{"profile":"ci-reduced","format":1}\'); p.chmod(0o600)',
                    ]
                )
                b.wait_api()
                stage["boot_changed"] = True
                stage["management"] = b.management("check", args.commit)
                stage["platform"] = b.platform("verify-reboot", args.commit)
                stage["https"] = https_check(b, password, work, args.commit)
            rehearsal.report["result"] = "passed"
        finally:
            for guest in reversed(guests):
                guest.stop()
            rehearsal.report["finished_at"] = utc()
            rehearsal.report["private_artifacts_uploaded"] = False
            rehearsal.save()
    # TemporaryDirectory removes every guest image, credential and raw log.
    return 0


if __name__ == "__main__":
    # Cancellation must run the VM/credential cleanup path as well.
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(SystemExit(143)))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--acceleration", choices=("auto", "kvm", "tcg"), default="auto")
    try:
        sys.exit(run(parser.parse_args()))
    except Exception as error:
        print(json.dumps({"result": "failed", "error_type": type(error).__name__}), file=sys.stderr)
        sys.exit(1)
