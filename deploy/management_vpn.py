"""Prepare a narrow WireGuard management path and confirm SSH restrictions."""

from __future__ import annotations

import argparse
import base64
import configparser
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import secrets
import signal
import shlex
import stat
import subprocess
import tempfile
import time

from runtime_profile import (
    DEVELOPMENT_IPV4,
    validate_development_management_rollback_target,
    validate_profile,
)


INTERFACE = "wg-sudo-dev"
SERVER = "10.204.43.1"
CLIENT = "10.204.43.2"
PORT = 51843
SSH_PORT = 2222
# WireGuard starts rekeying at 120 seconds; existing keys expire at 180 seconds.
MAX_HANDSHAKE_AGE_SECONDS = 180
CONFIG = Path("/etc/wireguard/wg-sudo-dev.conf")
SSH_POLICY = Path("/etc/ssh/sshd_config.d/00-sudo-management.conf")
STATE = Path("/var/lib/sudo-management")
MARKER = "# Managed SUDO management access\n"


class ManagementError(RuntimeError):
    pass


def key(value: str) -> str:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise ManagementError("invalid_wireguard_key") from None
    if len(decoded) != 32 or decoded == bytes(32) or base64.b64encode(decoded).decode() != value:
        raise ManagementError("invalid_wireguard_key")
    return value


def server_config(private: str, peer: str) -> str:
    return (
        f"[Interface]\nAddress = {SERVER}/30\nListenPort = {PORT}\n"
        f"PrivateKey = {key(private)}\nMTU = 1420\n\n"
        f"[Peer]\nPublicKey = {key(peer)}\nAllowedIPs = {CLIENT}/32\n"
    )


def validate_config(content: str) -> tuple[str, str]:
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_file(io.StringIO(content))
        if parser.defaults() or parser.sections() != ["Interface", "Peer"]:
            raise ValueError
        interface, peer = parser["Interface"], parser["Peer"]
        if set(interface) != {"address", "listenport", "privatekey", "mtu"} or set(peer) != {
            "publickey",
            "allowedips",
        }:
            raise ValueError
        if (
            interface["address"] != SERVER + "/30"
            or interface["listenport"] != str(PORT)
            or interface["mtu"] != "1420"
            or peer["allowedips"] != CLIENT + "/32"
        ):
            raise ValueError
        return key(interface["privatekey"]), key(peer["publickey"])
    except (configparser.Error, KeyError, ValueError):
        raise ManagementError("unexpected_management_config") from None


def ssh_policy(profile: str = "development") -> str:
    if profile not in ("mirror-development", "development", "ci-reduced"):
        raise ManagementError("invalid_management_profile")
    if profile == "ci-reduced":
        return MARKER + "AllowUsers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\n"
    return (
        MARKER + f"Port 22\nPort {SSH_PORT}\n"
        f"AllowUsers root@{CLIENT}/32 sudo-dev@{CLIENT}/32 sudo-deploy\n"
        "Match LocalPort 22\n    DenyUsers root sudo-dev\nMatch all\n"
    )


def validate_ssh_users(
    output: str, *, allowed: tuple[str, ...], denied: tuple[str, ...] = ()
) -> None:
    """Compare effective principals regardless of sshd's one-line or split output."""
    if not isinstance(output, str) or len(output) > 1024 * 1024:
        raise ManagementError("unexpected_effective_ssh_users")
    observed = {"allowusers": [], "denyusers": []}
    for line in output.splitlines():
        fields = line.split()
        if not fields:
            continue
        keyword = fields[0].lower()
        if keyword not in observed:
            if keyword.split("=", 1)[0] in observed:
                raise ManagementError("unexpected_effective_ssh_users")
            continue
        if fields[0] != keyword or len(fields) < 2:
            raise ManagementError("unexpected_effective_ssh_users")
        observed[keyword].extend(fields[1:])
    for keyword, expected in (("allowusers", allowed), ("denyusers", denied)):
        principals = observed[keyword]
        if len(principals) != len(set(principals)) or set(principals) != set(expected):
            raise ManagementError("unexpected_effective_ssh_users")


def run(arguments: list[str], *, input: str | None = None, timeout: int = 60) -> str:
    result = subprocess.run(
        arguments,
        input=input,
        text=True,
        capture_output=True,
        timeout=timeout,
        env={**os.environ, "LC_ALL": "C"},
    )
    if result.returncode:
        raise ManagementError("management_command_failed")
    return result.stdout.strip()


def read_private(path: Path, *, mode: int = 0o600, max_bytes: int = 4096) -> str:
    metadata = path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_uid != 0
        or metadata.st_gid != 0
        or stat.S_IMODE(metadata.st_mode) != mode
        or metadata.st_size > max_bytes
    ):
        raise ManagementError("unsafe_management_file")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor) as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise ManagementError("management_file_changed")
        return stream.read(max_bytes + 1)


def directory(path: Path) -> None:
    path.mkdir(mode=0o700, exist_ok=True)
    for component in (path, *path.parents):
        metadata = component.lstat()
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
            raise ManagementError("unsafe_management_directory")


def write(path: Path, content: str, mode: int) -> None:
    if path.exists() or path.is_symlink():
        read_private(path, mode=mode)
    descriptor, temporary = tempfile.mkstemp(prefix=".management-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def prepare(peer: str) -> dict:
    key(peer)
    directory(CONFIG.parent)
    directory(STATE)
    if not Path("/usr/bin/wg").exists():
        run(["apt-get", "update", "-qq"], timeout=180)
        run(["apt-get", "install", "-y", "--no-install-recommends", "wireguard-tools"], timeout=180)
    if CONFIG.exists() or CONFIG.is_symlink():
        private, existing_peer = validate_config(read_private(CONFIG))
        if existing_peer != peer:
            raise ManagementError("management_peer_changed")
    else:
        private = key(run(["/usr/bin/wg", "genkey"]))
        write(CONFIG, server_config(private, peer), 0o600)
    run(["modprobe", "wireguard"])
    run(["ufw", "allow", str(PORT) + "/udp", "comment", "SUDO WireGuard management"])
    run(
        [
            "ufw",
            "allow",
            "in",
            "on",
            INTERFACE,
            "to",
            SERVER,
            "port",
            str(SSH_PORT),
            "proto",
            "tcp",
            "comment",
            "SUDO management SSH",
        ]
    )
    run(["systemctl", "enable", "--now", "wg-quick@" + INTERFACE + ".service"])
    return {
        "interface": INTERFACE,
        "server": SERVER,
        "client": CLIENT,
        "port": PORT,
        "ssh_port": SSH_PORT,
        "server_public_key": run(["/usr/bin/wg", "pubkey"], input=private + "\n"),
        "ssh_restricted": False,
    }


def recent_peer(*, confirm_port: bool = False) -> None:
    _, peer = validate_config(read_private(CONFIG))
    rows = run(["/usr/bin/wg", "show", INTERFACE, "latest-handshakes"]).splitlines()
    found = [row.split() for row in rows if row.split() and row.split()[0] == peer]
    if len(rows) != 1 or len(found) != 1 or len(found[0]) != 2 or not found[0][1].isdigit():
        raise ManagementError("management_handshake_missing")
    handshake_at = int(found[0][1])
    if handshake_at == 0 or not 0 <= time.time() - handshake_at < MAX_HANDSHAKE_AGE_SECONDS:
        raise ManagementError("management_handshake_stale")
    connection = os.environ.get("SSH_CONNECTION", "").split()
    if (
        len(connection) != 4
        or connection[0] != CLIENT
        or connection[2] != SERVER
        or not connection[1].isdigit()
        or connection[3] not in ("22", str(SSH_PORT))
    ):
        raise ManagementError("activation_requires_vpn_ssh")
    if confirm_port and connection[3] != str(SSH_PORT):
        raise ManagementError("confirmation_requires_private_admin_port")


def firewall_boundary() -> None:
    status = run(["ufw", "status", "verbose"])
    if "Status: active\n" not in status + "\n" or (
        "Default: deny (incoming), allow (outgoing), disabled (routed)" not in status
    ):
        raise ManagementError("management_firewall_not_enforcing")
    allowed = {
        ("ufw", "allow", "22/tcp"),
        ("ufw", "allow", "80/tcp"),
        ("ufw", "allow", "443/tcp"),
        ("ufw", "allow", str(PORT) + "/udp"),
        (
            "ufw",
            "allow",
            "in",
            "on",
            INTERFACE,
            "to",
            SERVER,
            "port",
            str(SSH_PORT),
            "proto",
            "tcp",
        ),
    }
    present = set()
    for row in run(["ufw", "show", "added"]).splitlines():
        if not row.startswith("ufw "):
            continue
        fields = shlex.split(row)
        if "comment" in fields:
            fields = fields[: fields.index("comment")]
        rule = tuple(fields)
        if rule not in allowed:
            raise ManagementError("unexpected_management_firewall_rule")
        present.add(rule)
    if present != allowed:
        raise ManagementError("management_firewall_rule_missing")
    # The private rule is safe only while this exact single-peer configuration is active.
    validate_config(read_private(CONFIG))


@contextmanager
def transaction_lock():
    import fcntl

    directory(STATE)
    lock = STATE / "transaction.lock"
    if lock.exists() or lock.is_symlink():
        read_private(lock)
    descriptor = os.open(lock, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != 0
            or metadata.st_gid != 0
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ManagementError("unsafe_management_lock")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def ssh_session_started() -> float:
    boot = next(
        (
            int(row.split()[1])
            for row in Path("/proc/stat").read_text().splitlines()
            if row.startswith("btime ")
        ),
        None,
    )
    if boot is None:
        raise ManagementError("ssh_session_start_unknown")
    process = os.getpid()
    for _ in range(32):
        data = Path(f"/proc/{process}/stat").read_text()
        end = data.rfind(")")
        name, fields = data[data.index("(") + 1 : end], data[end + 2 :].split()
        if name.startswith("sshd"):
            return boot + int(fields[19]) / os.sysconf("SC_CLK_TCK")
        process = int(fields[1])
        if process <= 1:
            break
    raise ManagementError("ssh_session_start_unknown")


def public_boundary_proof(proof: dict, pending: dict) -> None:
    expected = {
        "nonce",
        "observed_at",
        "origin",
        "public_root_key_auth_denied",
        "public_admin_port_closed",
    }
    if (
        not isinstance(proof, dict)
        or set(proof) != expected
        or proof["nonce"] != pending["nonce"]
        or proof["origin"] != DEVELOPMENT_IPV4
        or proof["public_root_key_auth_denied"] is not True
        or proof["public_admin_port_closed"] is not True
        or type(proof["observed_at"]) not in (int, float)
        or not pending["started"] <= proof["observed_at"] <= time.time()
        or time.time() - proof["observed_at"] > 60
    ):
        raise ManagementError("fresh_external_boundary_proof_required")


def effective_policy() -> None:
    for user in ("root", "sudo-dev"):
        result = run(
            [
                "/usr/sbin/sshd",
                "-T",
                "-C",
                f"user={user},addr=203.0.113.1,host=public-check,laddr={DEVELOPMENT_IPV4},lport=22",
            ]
        )
        try:
            validate_ssh_users(
                result,
                allowed=(f"root@{CLIENT}/32", f"sudo-dev@{CLIENT}/32", "sudo-deploy"),
                denied=("root", "sudo-dev"),
            )
        except ManagementError:
            raise ManagementError("public_admin_policy_not_enforcing") from None
    listening = run(["ss", "-H", "-ltn", "sport = :2222"])
    if not listening:
        raise ManagementError("private_admin_port_not_listening")


def rollback_locked() -> bool:
    pending = STATE / "pending"
    if not pending.exists() and not pending.is_symlink():
        return False
    journal = json.loads(read_private(pending))
    if not isinstance(journal, dict) or journal.get("profile") != "development":
        raise ManagementError("management_transaction_profile_mismatch")
    if SSH_POLICY.exists() or SSH_POLICY.is_symlink():
        if read_private(SSH_POLICY) != ssh_policy():
            raise ManagementError("management_policy_changed")
    previous = STATE / "previous-ssh-policy"
    if previous.exists() or previous.is_symlink():
        write(SSH_POLICY, read_private(previous), 0o600)
    else:
        SSH_POLICY.unlink(missing_ok=True)
    run(["/usr/sbin/sshd", "-t"])
    run(["systemctl", "reload", "ssh.service"])
    pending.unlink()
    return True


def rollback() -> bool:
    with transaction_lock():
        return rollback_locked()


def sync_state() -> None:
    descriptor = os.open(STATE, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def activate(source: Path, commit: str) -> dict:
    with transaction_lock():
        return activate_locked(source, commit)


def activate_locked(source: Path, commit: str) -> dict:
    recent_peer()
    firewall_boundary()
    if run(["systemctl", "show", "ssh.socket", "--property=ActiveState", "--value"]) != "inactive":
        raise ManagementError("unexpected_ssh_socket_activation")
    # The rollback executable must remain stable and inaccessible to unprivileged users.
    source = source.resolve(strict=True)
    if source != STATE / "source/management_vpn.py":
        raise ManagementError("unexpected_rollback_source")
    directory(source.parent)
    read_private(source, max_bytes=65536)
    directory(STATE)
    if (STATE / "pending").exists():
        raise ManagementError("management_transaction_pending")
    policy = ssh_policy()
    if SSH_POLICY.exists() or SSH_POLICY.is_symlink():
        existing = read_private(SSH_POLICY)
        if existing != policy:
            raise ManagementError("unexpected_existing_ssh_policy")
        write(STATE / "previous-ssh-policy", existing, 0o600)
    else:
        (STATE / "previous-ssh-policy").unlink(missing_ok=True)
        effective = run(["/usr/sbin/sshd", "-T"]).splitlines()
        if any(line.startswith(("allowusers ", "denyusers ")) for line in effective):
            raise ManagementError("existing_ssh_user_policy")
    pending = {
        "profile": "development",
        "commit": commit,
        "started": time.time(),
        "nonce": secrets.token_hex(16),
    }
    write(STATE / "pending", json.dumps(pending) + "\n", 0o600)
    try:
        run(
            [
                "systemd-run",
                "--unit=sudo-management-rollback",
                "--collect",
                "--on-active=300s",
                "--timer-property=AccuracySec=1s",
                "/usr/bin/python3",
                str(source.resolve()),
                "rollback",
                "--commit",
                commit,
            ]
        )
        write(SSH_POLICY, policy, 0o600)
        run(["/usr/sbin/sshd", "-t"])
        run(["systemctl", "reload", "ssh.service"])
        effective_policy()
    except BaseException:
        rollback_locked()
        raise
    return {
        "management_source": CLIENT,
        "ssh_restricted": True,
        "confirmation_required": True,
        "rollback_seconds": 300,
        "nonce": pending["nonce"],
    }


def confirm(proof: dict) -> dict:
    with transaction_lock():
        recent_peer(confirm_port=True)
        pending = json.loads(read_private(STATE / "pending"))
        if not isinstance(pending, dict) or pending.get("profile") != "development":
            raise ManagementError("management_transaction_profile_mismatch")
        if ssh_session_started() <= pending["started"]:
            raise ManagementError("fresh_private_admin_session_required")
        public_boundary_proof(proof, pending)
        if read_private(SSH_POLICY) != ssh_policy():
            raise ManagementError("management_policy_changed")
        firewall_boundary()
        effective_policy()
        try:
            # Commit while the timer is still armed. A cancelled/killed process
            # before this atomic move is rolled back; after it, rollback is a
            # no-op and the already-proven private management access is final.
            pending["external_boundary"] = proof
            write(STATE / "pending", json.dumps(pending) + "\n", 0o600)
            confirmed = STATE / "confirmed"
            if confirmed.exists() or confirmed.is_symlink():
                read_private(confirmed)
            os.replace(STATE / "pending", confirmed)
            sync_state()
            run(["systemctl", "stop", "sudo-management-rollback.timer"])
            # A timer-fired rollback may be waiting for this lock. Stop it before committing.
            load = run(
                [
                    "systemctl",
                    "show",
                    "sudo-management-rollback.service",
                    "--property=LoadState",
                    "--value",
                ]
            )
            if load == "loaded":
                run(["systemctl", "stop", "sudo-management-rollback.service"])
            elif load != "not-found":
                raise ManagementError("unexpected_rollback_service_state")
            if read_private(SSH_POLICY) != ssh_policy():
                raise ManagementError("management_policy_changed")
        except BaseException:
            rollback_locked()
            raise
        return {"ssh_restricted": True, "confirmed": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "activate", "confirm", "rollback"))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--client-public-key")
    args = parser.parse_args()
    try:
        if args.operation == "rollback":
            validate_development_management_rollback_target()
        else:
            validate_profile("development", args.commit)
        if args.operation == "prepare":
            result = prepare(args.client_public_key or "")
        elif args.operation == "activate":
            result = activate(Path(__file__), args.commit)
        elif args.operation == "confirm":
            import sys

            encoded = sys.stdin.read(4097)
            if len(encoded) > 4096:
                raise ManagementError("external_boundary_proof_too_large")
            result = confirm(json.loads(encoded))
        else:
            result = {"rolled_back": rollback()}
        print(json.dumps({"operation": args.operation, "result": "passed", **result}))
        return 0
    except Exception as error:
        print(
            json.dumps(
                {
                    "operation": args.operation,
                    "result": "failed",
                    "reason": str(error)
                    if isinstance(error, ManagementError)
                    else "management_setup_failed",
                }
            )
        )
        return 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(SystemExit(143)))
    raise SystemExit(main())
