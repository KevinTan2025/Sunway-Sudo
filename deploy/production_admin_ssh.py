"""Transactionally move production administration to key-only SSH on one public port."""

from __future__ import annotations

import argparse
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
    read_private,
    run,
    ssh_session_started,
    validate_ssh_users,
    write,
)

PROFILE = "production"
ADMIN_PORT = 53808
PUBLIC_IPV4 = "89.23.82.43"
PUBLIC_IPV6 = "2a0f:1cc6:bab1::43"
SSH_POLICY = Path("/etc/ssh/sshd_config.d/00-sudo-production-management.conf")
STATE = Path("/var/lib/sudo-production-management")
ROLLBACK_UNIT = "sudo-production-management-rollback"
ROLLBACK_SECONDS = 300
MARKER = "# Managed SUDO production administration access\n"
# The retired WireGuard path is accepted only as the predecessor that rollback restores.
LEGACY_INTERFACE = "wg-sudo-prod"
LEGACY_SERVER = "10.204.44.1"
LEGACY_PORT = 51844
LEGACY_SSH_PORT = 2222
LEGACY_CONFIG = Path("/etc/wireguard/wg-sudo-prod.conf")
LEGACY_POLICY = (
    "# Managed SUDO production management access\n"
    "Port 22\nPort 2222\n"
    "PubkeyAuthentication yes\nPasswordAuthentication no\n"
    "KbdInteractiveAuthentication no\nAuthenticationMethods publickey\n"
    "PermitRootLogin prohibit-password\n"
    "AllowUsers root@10.204.44.2/32 sudo-deploy\n"
    "Match LocalPort 22\n    DenyUsers root\nMatch all\n"
)
WEB_RULES = frozenset({("ufw", "allow", "80/tcp"), ("ufw", "allow", "443/tcp")})
ADMIN_RULE = ("ufw", "allow", f"{ADMIN_PORT}/tcp")
LEGACY_RULES = frozenset(
    {
        ("ufw", "allow", "22/tcp"),
        ("ufw", "allow", f"{LEGACY_PORT}/udp"),
        (
            "ufw",
            "allow",
            "in",
            "on",
            LEGACY_INTERFACE,
            "to",
            LEGACY_SERVER,
            "port",
            str(LEGACY_SSH_PORT),
            "proto",
            "tcp",
        ),
    }
)
FINAL_RULES = WEB_RULES | {ADMIN_RULE}
TRANSITION_RULES = FINAL_RULES | LEGACY_RULES
REQUIRED_SETTINGS = {
    "pubkeyauthentication": "yes",
    "passwordauthentication": "no",
    "kbdinteractiveauthentication": "no",
    "authenticationmethods": "publickey",
    "permitrootlogin": "without-password",
    "maxauthtries": "3",
    "logingracetime": "20",
}
PROOF_FIELDS = {
    "nonce",
    "observed_at",
    "observer",
    "origin",
    "origin_ipv6",
    "admin_port_publickey_only",
    "ipv6_admin_port_publickey_only",
    "legacy_port_closed",
    "ipv6_legacy_port_closed",
}


def target(*, rollback: bool = False) -> None:
    runtime_profile.validate_platform()
    if rollback:
        # An absent data disk or changed application release must not block recovery.
        runtime_profile.mirror_system_identity()
    else:
        runtime_profile.mirror_identity()


def ssh_policy() -> str:
    return (
        MARKER
        + f"Port {ADMIN_PORT}\n"
        + "PubkeyAuthentication yes\nPasswordAuthentication no\n"
        + "KbdInteractiveAuthentication no\nAuthenticationMethods publickey\n"
        + "PermitRootLogin prohibit-password\n"
        + "MaxAuthTries 3\nLoginGraceTime 20\n"
        + "AllowUsers root sudo-deploy\n"
    )


def ipv6_ports(rules: frozenset) -> set[str]:
    return {rule[2] for rule in rules if len(rule) == 3}


def firewall_boundary(*accepted: frozenset) -> frozenset:
    """Return which exact rule set is enforced; anything else is refused."""
    accepted = accepted or (FINAL_RULES,)
    status = run(["ufw", "status", "verbose"])
    if "Status: active\n" not in status + "\n" or (
        "Default: deny (incoming), allow (outgoing), disabled (routed)" not in status
    ):
        raise ManagementError("administration_firewall_not_enforcing")
    known = frozenset().union(*accepted)
    present = set()
    for row in run(["ufw", "show", "added"]).splitlines():
        if not row.startswith("ufw "):
            continue
        fields = shlex.split(row)
        if "comment" in fields:
            fields = fields[: fields.index("comment")]
        if tuple(fields) not in known:
            raise ManagementError("unexpected_administration_firewall_rule")
        present.add(tuple(fields))
    matched = next((rules for rules in accepted if present == rules), None)
    if matched is None:
        raise ManagementError("administration_firewall_rule_missing")
    ipv6_firewall_boundary(status, ipv6_ports(matched))
    return matched


def ipv6_firewall_boundary(status: str, required: set[str]) -> None:
    content = runtime_profile.root_file(Path("/etc/default/ufw"), limit=65536).decode()
    settings = [row.strip() for row in content.splitlines() if row.strip().startswith("IPV6=")]
    if settings not in (["IPV6=yes"], ['IPV6="yes"']):
        raise ManagementError("administration_ipv6_firewall_disabled")
    observed = set()
    for row in status.splitlines():
        if "(v6)" not in row:
            continue
        match = re.fullmatch(
            r"(\d+/(?:tcp|udp))\s+\(v6\)\s+ALLOW IN\s+Anywhere \(v6\)(?:\s+#.*)?",
            row.strip(),
        )
        if match is None or match[1] not in required:
            raise ManagementError("unexpected_administration_ipv6_rule")
        observed.add(match[1])
    if observed != required:
        raise ManagementError("administration_ipv6_rule_missing")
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
                raise ManagementError("unexpected_administration_ipv6_chain")
            fields = fields[: index - 2] + fields[index + 2 :]
        if tuple(fields) not in expected:
            raise ManagementError("unexpected_administration_ipv6_chain")
        actual.add(tuple(fields))
    if actual != expected:
        raise ManagementError("administration_ipv6_chain_missing")


def effective_policy() -> None:
    contexts = (
        ("root", "203.0.113.1", PUBLIC_IPV4),
        ("root", "2001:db8::1", PUBLIC_IPV6),
        ("sudo-deploy", "203.0.113.1", PUBLIC_IPV4),
    )
    for user, address, local in contexts:
        output = run(
            [
                "/usr/sbin/sshd",
                "-T",
                "-C",
                f"user={user},addr={address},host=administration-check,"
                f"laddr={local},lport={ADMIN_PORT}",
            ]
        )
        try:
            validate_ssh_users(output, allowed=("root", "sudo-deploy"))
            lines = output.splitlines()
            for name, value in REQUIRED_SETTINGS.items():
                if [line for line in lines if line.startswith(name + " ")] != [f"{name} {value}"]:
                    raise ManagementError("public_key_policy_not_enforcing")
            if [line for line in lines if line.startswith("port ")] != [f"port {ADMIN_PORT}"]:
                raise ManagementError("unexpected_ssh_ports")
        except ManagementError:
            raise ManagementError("administration_ssh_policy_not_enforcing") from None
    if not run(["ss", "-H", "-ltn", f"sport = :{ADMIN_PORT}"]):
        raise ManagementError("administration_port_not_listening")
    for port in (22, LEGACY_SSH_PORT):
        if run(["ss", "-H", "-ltn", f"sport = :{port}"]):
            raise ManagementError("legacy_ssh_port_still_listening")


def session() -> tuple[str, str]:
    connection = os.environ.get("SSH_CONNECTION", "").split()
    if len(connection) != 4 or not connection[1].isdigit() or not connection[3].isdigit():
        raise ManagementError("ssh_session_required")
    return connection[2], connection[3]


def management_session() -> None:
    """Activation may start from the retired path or from the new administration port."""
    local, port = session()
    if (local, port) != (LEGACY_SERVER, str(LEGACY_SSH_PORT)) and port != str(ADMIN_PORT):
        raise ManagementError("activation_requires_management_session")


def public_admin_session() -> None:
    local, port = session()
    if port != str(ADMIN_PORT) or local not in (PUBLIC_IPV4, PUBLIC_IPV6):
        raise ManagementError("public_administration_session_required")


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
    if source != STATE / "source/production_admin_ssh.py":
        raise ManagementError("unexpected_rollback_source")
    directory(source.parent)
    for module, name in (
        (None, "production_admin_ssh.py"),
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


def prepare() -> dict:
    """Open the administration port next to the existing path; SSH is not changed yet."""
    firewall_boundary(TRANSITION_RULES - {ADMIN_RULE}, TRANSITION_RULES, FINAL_RULES)
    run(["ufw", "allow", f"{ADMIN_PORT}/tcp", "comment", "SUDO production administration SSH"])
    matched = firewall_boundary(TRANSITION_RULES, FINAL_RULES)
    return {
        "profile": PROFILE,
        "admin_port": ADMIN_PORT,
        "firewall": "final" if matched == FINAL_RULES else "transition",
        "ssh_changed": False,
    }


def activate(source: Path, commit: str) -> dict:
    with transaction_lock():
        management_session()
        firewall_boundary(TRANSITION_RULES, FINAL_RULES)
        if (
            run(["systemctl", "show", "ssh.socket", "--property=ActiveState", "--value"])
            != "inactive"
        ):
            raise ManagementError("unexpected_ssh_socket_activation")
        source = stable_source(source)
        if (STATE / "pending").exists() or (STATE / "pending").is_symlink():
            raise ManagementError("management_transaction_pending")
        policy = ssh_policy()
        existing = read_private(SSH_POLICY)
        if existing not in (LEGACY_POLICY, policy):
            raise ManagementError("unexpected_existing_ssh_policy")
        write(STATE / "previous-ssh-policy", existing, 0o600)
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
                    f"--on-active={ROLLBACK_SECONDS}s",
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
            "admin_port": ADMIN_PORT,
            "confirmation_required": True,
            "rollback_seconds": ROLLBACK_SECONDS,
            "nonce": pending["nonce"],
        }


def boundary_proof(proof: dict, pending: dict) -> None:
    if (
        not isinstance(proof, dict)
        or set(proof) != PROOF_FIELDS
        or proof["nonce"] != pending["nonce"]
        or proof["origin"] != PUBLIC_IPV4
        or proof["origin_ipv6"] != PUBLIC_IPV6
        or not isinstance(proof["observer"], str)
        or not 1 <= len(proof["observer"]) <= 64
        or any(
            proof[name] is not True
            for name in (
                "admin_port_publickey_only",
                "ipv6_admin_port_publickey_only",
                "legacy_port_closed",
                "ipv6_legacy_port_closed",
            )
        )
        or type(proof["observed_at"]) not in (int, float)
        or not math.isfinite(proof["observed_at"])
        or not pending["started"] <= proof["observed_at"] <= time.time()
        or time.time() - proof["observed_at"] > 60
    ):
        raise ManagementError("fresh_external_boundary_proof_required")


def confirm(proof: dict) -> dict:
    with transaction_lock():
        public_admin_session()
        pending = journal()
        if ssh_session_started() <= pending["started"]:
            raise ManagementError("fresh_administration_session_required")
        boundary_proof(proof, pending)
        if read_private(SSH_POLICY) != ssh_policy():
            raise ManagementError("management_policy_changed")
        firewall_boundary(TRANSITION_RULES, FINAL_RULES)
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
        return {"profile": PROFILE, "admin_port": ADMIN_PORT, "confirmed": True}


def retire(commit: str) -> dict:
    """Remove the WireGuard path and port 22 only after the new access was confirmed."""
    with transaction_lock():
        public_admin_session()
        if (STATE / "pending").exists() or (STATE / "pending").is_symlink():
            raise ManagementError("management_transaction_pending")
        confirmed = runtime_profile.unique_json(read_private(STATE / "confirmed"))
        if not isinstance(confirmed, dict) or confirmed.get("profile") != PROFILE:
            raise ManagementError("administration_confirmation_required")
        if read_private(SSH_POLICY) != ssh_policy():
            raise ManagementError("administration_confirmation_required")
        effective_policy()
        present = firewall_boundary(TRANSITION_RULES, FINAL_RULES)
        for rule in sorted(LEGACY_RULES & present):
            run(["ufw", "--force", "delete", *rule[1:]])
        run(["systemctl", "disable", "--now", f"wg-quick@{LEGACY_INTERFACE}.service"])
        if LEGACY_CONFIG.exists() or LEGACY_CONFIG.is_symlink():
            write(STATE / "retired-wg-sudo-prod.conf", read_private(LEGACY_CONFIG), 0o600)
            LEGACY_CONFIG.unlink()
        sync_state()
        firewall_boundary(FINAL_RULES)
        if Path("/sys/class/net", LEGACY_INTERFACE).exists():
            raise ManagementError("legacy_interface_still_present")
        effective_policy()
        return {"profile": PROFILE, "retired": LEGACY_INTERFACE, "commit": commit}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation", choices=("prepare", "activate", "confirm", "retire", "rollback")
    )
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    try:
        if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
            raise ManagementError("full_commit_required")
        target(rollback=args.operation == "rollback")
        if args.operation == "prepare":
            result = prepare()
        elif args.operation == "activate":
            result = activate(Path(__file__), args.commit)
        elif args.operation == "confirm":
            import sys

            encoded = sys.stdin.read(4097)
            if len(encoded) > 4096:
                raise ManagementError("external_boundary_proof_too_large")
            result = confirm(runtime_profile.unique_json(encoded))
        elif args.operation == "retire":
            result = retire(args.commit)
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
