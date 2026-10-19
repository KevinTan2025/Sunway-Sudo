"""Create and transactionally restrict the fixed production management path."""

from __future__ import annotations

import argparse
import configparser
import io
import json
import math
import os
import re
import secrets
import shlex
import signal
import stat
import time
from contextlib import contextmanager
from pathlib import Path

import management_vpn as common
import runtime_profile
from management_vpn import (
    ManagementError,
    directory,
    key,
    read_private,
    run,
    ssh_session_started,
    validate_ssh_users,
    write,
)

PROFILE = "production"
INTERFACE = "wg-sudo-prod"
SERVER = "10.204.44.1"
CLIENT = "10.204.44.2"
PORT = 51844
SSH_PORT = 2222
PUBLIC_IPV4 = "89.23.82.43"
PUBLIC_IPV6 = "2a0f:1cc6:bab1::43"
MAX_HANDSHAKE_AGE_SECONDS = 180
CONFIG = Path("/etc/wireguard/wg-sudo-prod.conf")
SSH_POLICY = Path("/etc/ssh/sshd_config.d/00-sudo-production-management.conf")
STATE = Path("/var/lib/sudo-production-management")
ROLLBACK_UNIT = "sudo-production-management-rollback"
MARKER = "# Managed SUDO production management access\n"


def target(*, rollback: bool = False) -> None:
    runtime_profile.validate_platform()
    if rollback:
        # An absent data disk or changed application release must not block recovery.
        runtime_profile.mirror_system_identity()
    else:
        runtime_profile.mirror_identity()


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


def ssh_policy() -> str:
    return (
        MARKER
        + f"Port 22\nPort {SSH_PORT}\n"
        + "PubkeyAuthentication yes\nPasswordAuthentication no\n"
        + "KbdInteractiveAuthentication no\nAuthenticationMethods publickey\n"
        + "PermitRootLogin prohibit-password\n"
        + f"AllowUsers root@{CLIENT}/32 sudo-deploy\n"
        + "Match LocalPort 22\n    DenyUsers root\nMatch all\n"
    )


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
    run(["ufw", "allow", str(PORT) + "/udp", "comment", "SUDO production WireGuard"])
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
            "SUDO production management SSH",
        ]
    )
    run(["systemctl", "enable", "--now", "wg-quick@" + INTERFACE + ".service"])
    return {
        "profile": PROFILE,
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
    at = int(found[0][1])
    if at == 0 or not 0 <= time.time() - at < MAX_HANDSHAKE_AGE_SECONDS:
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
    ipv6_firewall_boundary(status)
    validate_config(read_private(CONFIG))


def ipv6_firewall_boundary(status: str) -> None:
    content = runtime_profile.root_file(Path("/etc/default/ufw"), limit=65536).decode()
    settings = [row.strip() for row in content.splitlines() if row.strip().startswith("IPV6=")]
    if settings not in (["IPV6=yes"], ['IPV6="yes"']):
        raise ManagementError("management_ipv6_firewall_disabled")
    required = {"22/tcp", "80/tcp", "443/tcp", f"{PORT}/udp"}
    observed = set()
    for row in status.splitlines():
        if "(v6)" not in row:
            continue
        match = re.fullmatch(
            r"(\d+/(?:tcp|udp))\s+\(v6\)\s+ALLOW IN\s+Anywhere \(v6\)(?:\s+#.*)?",
            row.strip(),
        )
        if match is None or match[1] not in required:
            raise ManagementError("unexpected_management_ipv6_rule")
        observed.add(match[1])
    if observed != required:
        raise ManagementError("management_ipv6_rule_missing")
    expected = {
        ("-A", "ufw6-user-input", "-p", protocol, "-m", protocol, "--dport", port, "-j", "ACCEPT")
        for port, protocol in (entry.split("/") for entry in required)
    }
    actual = set()
    for row in run(["ip6tables", "-S", "ufw6-user-input"]).splitlines():
        fields = shlex.split(row)
        if fields == ["-N", "ufw6-user-input"]:
            continue
        # UFW may attach a comment; it does not change the packet match.
        if "--comment" in fields:
            index = fields.index("--comment")
            if (
                index < 2
                or fields[index - 2 : index] != ["-m", "comment"]
                or index + 1 >= len(fields)
            ):
                raise ManagementError("unexpected_management_ipv6_chain")
            fields = fields[: index - 2] + fields[index + 2 :]
        if tuple(fields) not in expected:
            raise ManagementError("unexpected_management_ipv6_chain")
        actual.add(tuple(fields))
    if actual != expected:
        raise ManagementError("management_ipv6_chain_missing")


def effective_policy() -> None:
    contexts = [
        ("root", "203.0.113.1", PUBLIC_IPV4, 22, ("root",)),
        ("root", "2001:db8::1", PUBLIC_IPV6, 22, ("root",)),
        ("root", CLIENT, SERVER, SSH_PORT, ()),
        ("sudo-deploy", "203.0.113.1", PUBLIC_IPV4, 22, ("root",)),
    ]
    required = {
        "pubkeyauthentication": "yes",
        "passwordauthentication": "no",
        "kbdinteractiveauthentication": "no",
        "authenticationmethods": "publickey",
        "permitrootlogin": "without-password",
    }
    for user, address, local, port, denied in contexts:
        output = run(
            [
                "/usr/sbin/sshd",
                "-T",
                "-C",
                f"user={user},addr={address},host=management-check,laddr={local},lport={port}",
            ]
        )
        try:
            validate_ssh_users(output, allowed=(f"root@{CLIENT}/32", "sudo-deploy"), denied=denied)
            for name, value in required.items():
                if [line for line in output.splitlines() if line.startswith(name + " ")] != [
                    name + " " + value
                ]:
                    raise ManagementError("public_key_policy_not_enforcing")
        except ManagementError:
            raise ManagementError("management_ssh_policy_not_enforcing") from None
    if not run(["ss", "-H", "-ltn", f"sport = :{SSH_PORT}"]):
        raise ManagementError("private_admin_port_not_listening")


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


def sync_state() -> None:
    descriptor = os.open(STATE, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def stable_source(source: Path) -> Path:
    source = source.resolve(strict=True)
    if source != STATE / "source/production_management_vpn.py":
        raise ManagementError("unexpected_rollback_source")
    directory(source.parent)
    for module, name in (
        (None, "production_management_vpn.py"),
        (common, "management_vpn.py"),
        (runtime_profile, "runtime_profile.py"),
    ):
        path = source.parent / name
        if module is not None and Path(module.__file__).resolve(strict=True) != path:
            raise ManagementError("unexpected_rollback_dependency")
        read_private(path, max_bytes=65536)
    return source


def journal() -> dict:
    value = runtime_profile.unique_json(read_private(STATE / "pending"))
    if (
        not isinstance(value, dict)
        or value.get("profile") != PROFILE
        or not re.fullmatch(r"[0-9a-f]{40}", str(value.get("commit", "")))
        or not re.fullmatch(r"[0-9a-f]{32}", str(value.get("nonce", "")))
        or type(value.get("started")) not in (int, float)
        or not math.isfinite(value["started"])
    ):
        raise ManagementError("management_transaction_profile_mismatch")
    return value


def rollback_locked() -> bool:
    pending = STATE / "pending"
    if not pending.exists() and not pending.is_symlink():
        return False
    journal()
    if (SSH_POLICY.exists() or SSH_POLICY.is_symlink()) and read_private(
        SSH_POLICY
    ) != ssh_policy():
        raise ManagementError("management_policy_changed")
    previous = STATE / "previous-ssh-policy"
    if previous.exists() or previous.is_symlink():
        write(SSH_POLICY, read_private(previous), 0o600)
    else:
        SSH_POLICY.unlink(missing_ok=True)
    run(["/usr/sbin/sshd", "-t"])
    run(["systemctl", "reload", "ssh.service"])
    pending.unlink()
    sync_state()
    return True


def rollback() -> bool:
    with transaction_lock():
        return rollback_locked()


def activate(source: Path, commit: str) -> dict:
    with transaction_lock():
        recent_peer()
        firewall_boundary()
        if (
            run(["systemctl", "show", "ssh.socket", "--property=ActiveState", "--value"])
            != "inactive"
        ):
            raise ManagementError("unexpected_ssh_socket_activation")
        source = stable_source(source)
        if (STATE / "pending").exists() or (STATE / "pending").is_symlink():
            raise ManagementError("management_transaction_pending")
        policy = ssh_policy()
        if SSH_POLICY.exists() or SSH_POLICY.is_symlink():
            existing = read_private(SSH_POLICY)
            if existing != policy:
                raise ManagementError("unexpected_existing_ssh_policy")
            write(STATE / "previous-ssh-policy", existing, 0o600)
        else:
            effective = run(["/usr/sbin/sshd", "-T"]).splitlines()
            if any(line.startswith(("allowusers ", "denyusers ")) for line in effective):
                raise ManagementError("existing_ssh_user_policy")
            (STATE / "previous-ssh-policy").unlink(missing_ok=True)
        pending = {
            "profile": PROFILE,
            "commit": commit,
            "started": time.time(),
            "nonce": secrets.token_hex(16),
        }
        write(STATE / "pending", json.dumps(pending) + "\n", 0o600)
        sync_state()
        try:
            run(
                [
                    "systemd-run",
                    "--unit=" + ROLLBACK_UNIT,
                    "--collect",
                    "--on-active=300s",
                    "--timer-property=AccuracySec=1s",
                    "/usr/bin/python3",
                    "-B",
                    str(source),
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
            "profile": PROFILE,
            "management_source": CLIENT,
            "ssh_restricted": True,
            "confirmation_required": True,
            "rollback_seconds": 300,
            "nonce": pending["nonce"],
        }


def public_boundary_proof(proof: dict, pending: dict) -> None:
    expected = {
        "nonce",
        "observed_at",
        "origin",
        "public_root_key_auth_denied",
        "public_admin_port_closed",
        "origin_ipv6",
        "public_ipv6_root_key_auth_denied",
        "public_ipv6_admin_port_closed",
    }
    if (
        not isinstance(proof, dict)
        or set(proof) != expected
        or proof["nonce"] != pending["nonce"]
        or proof["origin"] != PUBLIC_IPV4
        or proof["origin_ipv6"] != PUBLIC_IPV6
        or proof["public_root_key_auth_denied"] is not True
        or proof["public_admin_port_closed"] is not True
        or proof["public_ipv6_root_key_auth_denied"] is not True
        or proof["public_ipv6_admin_port_closed"] is not True
        or type(proof["observed_at"]) not in (int, float)
        or not math.isfinite(proof["observed_at"])
        or not pending["started"] <= proof["observed_at"] <= time.time()
        or time.time() - proof["observed_at"] > 60
    ):
        raise ManagementError("fresh_external_boundary_proof_required")


def confirm(proof: dict) -> dict:
    with transaction_lock():
        recent_peer(confirm_port=True)
        pending = journal()
        if ssh_session_started() <= pending["started"]:
            raise ManagementError("fresh_private_admin_session_required")
        public_boundary_proof(proof, pending)
        if read_private(SSH_POLICY) != ssh_policy():
            raise ManagementError("management_policy_changed")
        firewall_boundary()
        effective_policy()
        try:
            pending["external_boundary"] = proof
            write(STATE / "pending", json.dumps(pending) + "\n", 0o600)
            confirmed = STATE / "confirmed"
            if confirmed.exists() or confirmed.is_symlink():
                read_private(confirmed)
            os.replace(STATE / "pending", confirmed)
        except BaseException:
            rollback_locked()
            raise
        try:
            sync_state()
            run(["systemctl", "stop", ROLLBACK_UNIT + ".timer"])
            load = run(
                ["systemctl", "show", ROLLBACK_UNIT + ".service", "--property=LoadState", "--value"]
            )
            if load == "loaded":
                run(["systemctl", "stop", ROLLBACK_UNIT + ".service"])
            elif load != "not-found":
                raise ManagementError("unexpected_rollback_service_state")
            if read_private(SSH_POLICY) != ssh_policy():
                raise ManagementError("management_policy_changed")
        except Exception:  # noqa: BLE001 - committed state must be reported even when cleanup fails.
            return {
                "profile": PROFILE,
                "confirmed": True,
                "cleanup_pending": True,
                "reason": "confirmation_cleanup_unverified",
            }
        return {"profile": PROFILE, "ssh_restricted": True, "confirmed": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "activate", "confirm", "rollback"))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--client-public-key")
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
            raise ManagementError("full_commit_required")
        target(rollback=args.operation == "rollback")
        if args.operation == "prepare":
            result = prepare(args.client_public_key or "")
        elif args.operation == "activate":
            result = activate(Path(__file__), args.commit)
        elif args.operation == "confirm":
            import sys

            encoded = sys.stdin.read(4097)
            if len(encoded) > 4096:
                raise ManagementError("external_boundary_proof_too_large")
            result = confirm(runtime_profile.unique_json(encoded))
        else:
            result = {"rolled_back": rollback()}
        print(json.dumps({"operation": args.operation, "result": "passed", **result}))
        return 0
    except Exception as error:  # noqa: BLE001 - CLI must never expose command/config/credential errors.
        print(
            json.dumps(
                {
                    "operation": args.operation,
                    "result": "failed",
                    "reason": str(error)
                    if isinstance(error, ManagementError)
                    else "production_management_failed",
                }
            )
        )
        return 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(SystemExit(143)))
    raise SystemExit(main())
