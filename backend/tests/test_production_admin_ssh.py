import hashlib
import importlib.util
import json
import sys
from contextlib import nullcontext
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy"))
spec = importlib.util.spec_from_file_location(
    "production_admin_ssh", ROOT / "deploy/production_admin_ssh.py"
)
admin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admin)
COMMIT = "a" * 40
NONCE = "b" * 32
# sha256 of /etc/ssh/sshd_config.d/00-sudo-production-management.conf on PROD before migration.
LEGACY_POLICY_SHA256 = "61d9c627748b4831019f40740c55e83eee2aae80caab69f0ab69545f38538c0f"


def test_scope_keeps_production_state_and_leaves_development_unchanged():
    assert admin.PROFILE == "production"
    assert admin.ADMIN_PORT == 53808
    assert admin.STATE == Path("/var/lib/sudo-production-management")
    assert admin.ROLLBACK_UNIT == "sudo-production-management-rollback"
    assert admin.SSH_POLICY == Path("/etc/ssh/sshd_config.d/00-sudo-production-management.conf")
    assert admin.common.INTERFACE == "wg-sudo-dev"
    assert admin.common.STATE == Path("/var/lib/sudo-management")


def test_policy_is_key_only_on_one_public_port():
    policy = admin.ssh_policy()
    assert policy.startswith(admin.MARKER)
    assert [line for line in policy.splitlines() if line.startswith("Port ")] == ["Port 53808"]
    for line in (
        "AuthenticationMethods publickey",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "PermitRootLogin prohibit-password",
        "MaxAuthTries 3",
        "LoginGraceTime 20",
        "AllowUsers root sudo-deploy",
    ):
        assert line + "\n" in policy
    assert "Match" not in policy and "10.204.44" not in policy


def test_legacy_policy_is_the_exact_predecessor_text():
    assert admin.LEGACY_POLICY.startswith("# Managed SUDO production management access\n")
    assert "AllowUsers root@10.204.44.2/32 sudo-deploy\n" in admin.LEGACY_POLICY
    assert admin.LEGACY_POLICY != admin.ssh_policy()


def ufw_rules(rules):
    lines = []
    for rule in sorted(rules):
        comment = " comment 'SUDO'" if rule == admin.ADMIN_RULE else ""
        lines.append(" ".join(rule) + comment)
    return "\n".join(lines)


def ipv6_status(ports):
    return "\n".join(f"{port} (v6) ALLOW IN Anywhere (v6)" for port in sorted(ports))


def ipv6_chain(ports):
    return "\n".join(
        ["-N ufw6-user-input"]
        + [
            f"-A ufw6-user-input -p {protocol} -m {protocol} --dport {port} -j ACCEPT"
            for port, protocol in (entry.split("/") for entry in sorted(ports))
        ]
    )


@pytest.fixture
def firewall(monkeypatch):
    state = {"rules": set(admin.TRANSITION_RULES - {admin.ADMIN_RULE}), "commands": []}
    monkeypatch.setattr(admin.runtime_profile, "root_file", lambda *_, **__: b"IPV6=yes\n")

    def run(args, **_):
        state["commands"].append(tuple(args))
        ports = admin.ipv6_ports(frozenset(state["rules"]))
        if args[0] == "ip6tables":
            return ipv6_chain(ports)
        if args[:2] == ["ufw", "status"]:
            return (
                "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
                + ipv6_status(ports)
            )
        if args[:3] == ["ufw", "show", "added"]:
            return ufw_rules(state["rules"])
        if args[:2] == ["ufw", "allow"]:
            state["rules"].add(tuple(args[: args.index("comment")]))
            return ""
        if args[:3] == ["ufw", "--force", "delete"]:
            state["rules"].discard(("ufw", *args[3:]))
            return ""
        return ""

    monkeypatch.setattr(admin, "run", run)
    return state


def test_prepare_adds_only_the_administration_port_and_leaves_ssh_alone(firewall):
    result = admin.prepare()
    assert result == {
        "profile": "production",
        "admin_port": 53808,
        "firewall": "transition",
        "ssh_changed": False,
    }
    assert frozenset(firewall["rules"]) == admin.TRANSITION_RULES
    assert not any("sshd" in " ".join(command) for command in firewall["commands"])
    assert admin.prepare()["firewall"] == "transition"


@pytest.mark.parametrize(
    "extra", [("ufw", "allow", "2222/tcp"), ("ufw", "allow", "22"), ("ufw", "allow", "8080/tcp")]
)
def test_firewall_is_exact_and_refuses_unknown_rules(firewall, extra):
    firewall["rules"] = set(admin.FINAL_RULES) | {extra}
    with pytest.raises(admin.ManagementError, match="unexpected_administration_firewall_rule"):
        admin.firewall_boundary(admin.TRANSITION_RULES, admin.FINAL_RULES)


def test_firewall_reports_which_exact_set_is_enforced(firewall):
    firewall["rules"] = set(admin.TRANSITION_RULES)
    assert admin.firewall_boundary(admin.TRANSITION_RULES, admin.FINAL_RULES) == (
        admin.TRANSITION_RULES
    )
    firewall["rules"] = set(admin.FINAL_RULES)
    assert admin.firewall_boundary() == admin.FINAL_RULES
    firewall["rules"] = set(admin.FINAL_RULES - {admin.ADMIN_RULE})
    with pytest.raises(admin.ManagementError, match="administration_firewall_rule_missing"):
        admin.firewall_boundary()


def test_final_firewall_requires_matching_ipv6_packet_rules(firewall, monkeypatch):
    firewall["rules"] = set(admin.FINAL_RULES)
    original = admin.run

    def stale_chain(args, **kwargs):
        if args[0] == "ip6tables":
            return ipv6_chain({"22/tcp", "80/tcp", "443/tcp", "53808/tcp"})
        return original(args, **kwargs)

    monkeypatch.setattr(admin, "run", stale_chain)
    with pytest.raises(admin.ManagementError, match="unexpected_administration_ipv6_chain"):
        admin.firewall_boundary()


def test_inactive_firewall_is_refused(monkeypatch):
    monkeypatch.setattr(admin, "run", lambda *_, **__: "Status: inactive")
    with pytest.raises(admin.ManagementError, match="administration_firewall_not_enforcing"):
        admin.firewall_boundary()


def effective_output():
    return (
        "port 53808\nallowusers root sudo-deploy\n"
        "pubkeyauthentication yes\npasswordauthentication no\n"
        "kbdinteractiveauthentication no\nauthenticationmethods publickey\n"
        "permitrootlogin without-password\nmaxauthtries 3\nlogingracetime 20\n"
    )


def test_effective_policy_checks_both_families_deploy_user_and_listeners(monkeypatch):
    commands = []

    def run(args, **_):
        commands.append(args)
        if args[0] == "/usr/sbin/sshd":
            return effective_output()
        return "LISTEN" if args[-1] == "sport = :53808" else ""

    monkeypatch.setattr(admin, "run", run)
    admin.effective_policy()
    contexts = [command[-1] for command in commands if command[0] == "/usr/sbin/sshd"]
    assert "laddr=89.23.82.43,lport=53808" in contexts[0]
    assert "laddr=2a0f:1cc6:bab1::43,lport=53808" in contexts[1]
    assert contexts[2].startswith("user=sudo-deploy,")
    assert ["ss", "-H", "-ltn", "sport = :22"] in commands
    assert ["ss", "-H", "-ltn", "sport = :2222"] in commands


@pytest.mark.parametrize(
    "before,after",
    [
        ("passwordauthentication no", "passwordauthentication yes"),
        ("authenticationmethods publickey", "authenticationmethods any"),
        ("maxauthtries 3", "maxauthtries 6"),
        ("allowusers root sudo-deploy", "allowusers root sudo-deploy kevin"),
        ("port 53808\n", "port 53808\nport 22\n"),
    ],
)
def test_effective_policy_rejects_expanded_access(monkeypatch, before, after):
    monkeypatch.setattr(
        admin, "run", lambda *_, **__: effective_output().replace(before, after) + "LISTEN"
    )
    with pytest.raises(admin.ManagementError, match="administration_ssh_policy_not_enforcing"):
        admin.effective_policy()


@pytest.mark.parametrize("port", ["22", "2222"])
def test_effective_policy_refuses_a_legacy_listener(monkeypatch, port):
    def run(args, **_):
        if args[0] == "/usr/sbin/sshd":
            return effective_output()
        return "LISTEN" if args[-1] in ("sport = :53808", f"sport = :{port}") else ""

    monkeypatch.setattr(admin, "run", run)
    with pytest.raises(admin.ManagementError, match="legacy_ssh_port_still_listening"):
        admin.effective_policy()


@pytest.mark.parametrize(
    "connection,activation,public",
    [
        ("10.204.44.2 50000 10.204.44.1 2222", True, False),
        ("203.0.113.9 50000 89.23.82.43 53808", True, True),
        ("2001:db8::9 50000 2a0f:1cc6:bab1::43 53808", True, True),
        ("203.0.113.9 50000 89.23.82.43 22", False, False),
        ("10.204.44.2 50000 10.204.44.1 22", False, False),
        ("", False, False),
    ],
)
def test_sessions_are_checked_by_local_address_and_port(
    monkeypatch, connection, activation, public
):
    monkeypatch.setenv("SSH_CONNECTION", connection)
    for check, allowed in (
        (admin.management_session, activation),
        (admin.public_admin_session, public),
    ):
        if allowed:
            check()
        else:
            with pytest.raises(admin.ManagementError):
                check()


def proof():
    return {
        "nonce": NONCE,
        "observed_at": 999,
        "observer": "status-host 89.23.82.44",
        "origin": "89.23.82.43",
        "origin_ipv6": "2a0f:1cc6:bab1::43",
        "admin_port_publickey_only": True,
        "ipv6_admin_port_publickey_only": True,
        "legacy_port_closed": True,
        "ipv6_legacy_port_closed": True,
    }


@pytest.mark.parametrize(
    "change",
    [
        {"origin": "89.23.82.44"},
        {"nonce": "c" * 32},
        {"observed_at": 899},
        {"observed_at": 939},
        {"observed_at": 1001},
        {"observed_at": float("nan")},
        {"observed_at": True},
        {"observer": ""},
        {"admin_port_publickey_only": False},
        {"ipv6_admin_port_publickey_only": "yes"},
        {"legacy_port_closed": False},
        {"ipv6_legacy_port_closed": False},
        {"extra": True},
    ],
)
def test_confirmation_requires_fresh_external_evidence(monkeypatch, change):
    monkeypatch.setattr(admin.time, "time", lambda: 1000)
    pending = {"nonce": NONCE, "started": 900}
    evidence = proof()
    admin.boundary_proof(evidence, pending)
    evidence.update(change)
    with pytest.raises(admin.ManagementError, match="fresh_external_boundary_proof_required"):
        admin.boundary_proof(evidence, pending)


@pytest.fixture
def transaction(monkeypatch, tmp_path):
    events = []
    monkeypatch.setattr(admin, "STATE", tmp_path)
    monkeypatch.setattr(admin, "SSH_POLICY", tmp_path / "policy")
    monkeypatch.setattr(admin, "LEGACY_CONFIG", tmp_path / "wg-sudo-prod.conf")
    monkeypatch.setattr(admin, "read_private", lambda path, **kwargs: path.read_text())
    monkeypatch.setattr(admin, "write", lambda path, content, mode: path.write_text(content))
    monkeypatch.setattr(admin, "directory", lambda _: None)
    monkeypatch.setattr(admin, "transaction_lock", nullcontext)
    monkeypatch.setattr(admin, "management_session", lambda: events.append("management"))
    monkeypatch.setattr(admin, "public_admin_session", lambda: events.append("public"))
    monkeypatch.setattr(
        admin, "firewall_boundary", lambda *sets: events.append("firewall") or sets[0]
    )
    monkeypatch.setattr(admin, "effective_policy", lambda: events.append("effective"))
    monkeypatch.setattr(admin, "sync_state", lambda: events.append("durable"))
    monkeypatch.setattr(admin, "ssh_session_started", lambda: 950)
    monkeypatch.setattr(admin.time, "time", lambda: 1000)
    monkeypatch.setattr(admin.secrets, "token_hex", lambda _: NONCE)
    (tmp_path / "policy").write_text(admin.LEGACY_POLICY)

    def run(args, **_):
        events.append(tuple(args))
        if "--property=ActiveState" in args:
            return "inactive"
        return "loaded" if "--property=LoadState" in args else ""

    monkeypatch.setattr(admin, "run", run)
    return tmp_path, events


def activate(path, monkeypatch):
    source = path / "source/production_admin_ssh.py"
    monkeypatch.setattr(admin, "stable_source", lambda _: source)
    return source, admin.activate(source, COMMIT)


def after_activation(monkeypatch):
    """A new session on the administration port, then fresh external evidence."""
    monkeypatch.setattr(admin.time, "time", lambda: 1030)
    monkeypatch.setattr(admin, "ssh_session_started", lambda: 1010)
    return {**proof(), "observed_at": 1020}


def test_activation_saves_legacy_policy_and_arms_rollback_before_changing_ssh(
    transaction, monkeypatch
):
    path, events = transaction
    source, result = activate(path, monkeypatch)
    assert result["nonce"] == NONCE and result["rollback_seconds"] == 300
    assert (path / "previous-ssh-policy").read_text() == admin.LEGACY_POLICY
    assert (path / "policy").read_text() == admin.ssh_policy()
    watchdog = next(row for row in events if isinstance(row, tuple) and row[0] == "systemd-run")
    assert "--unit=sudo-production-management-rollback" in watchdog
    assert watchdog[-4:] == (str(source), "rollback", "--commit", COMMIT)
    assert events.index(watchdog) < events.index(("systemctl", "reload", "ssh.service"))
    assert events.index("management") < events.index(watchdog)


def test_activation_refuses_an_unknown_existing_policy(transaction, monkeypatch):
    path, events = transaction
    (path / "policy").write_text("PermitRootLogin yes\n")
    with pytest.raises(admin.ManagementError, match="unexpected_existing_ssh_policy"):
        activate(path, monkeypatch)
    assert not (path / "pending").exists()
    assert not any(isinstance(row, tuple) and row[0] == "systemd-run" for row in events)


def test_activation_failure_restores_the_legacy_policy_immediately(transaction, monkeypatch):
    path, _ = transaction

    def fail():
        raise admin.ManagementError("administration_ssh_policy_not_enforcing")

    monkeypatch.setattr(admin, "effective_policy", fail)
    with pytest.raises(admin.ManagementError, match="administration_ssh_policy_not_enforcing"):
        activate(path, monkeypatch)
    assert (path / "policy").read_text() == admin.LEGACY_POLICY
    assert not (path / "pending").exists()


def test_rollback_restores_the_legacy_policy_and_leaves_the_firewall(transaction, monkeypatch):
    path, events = transaction
    activate(path, monkeypatch)
    events.clear()
    assert admin.rollback_locked() is True
    assert (path / "policy").read_text() == admin.LEGACY_POLICY
    assert ("systemctl", "reload", "ssh.service") in events
    assert not any(isinstance(row, tuple) and row[0] == "ufw" for row in events)


def test_confirmation_commits_before_stopping_the_rollback_timer(transaction, monkeypatch):
    path, events = transaction
    activate(path, monkeypatch)
    evidence = after_activation(monkeypatch)
    events.clear()
    assert admin.confirm(evidence) == {
        "profile": "production",
        "admin_port": 53808,
        "confirmed": True,
    }
    assert events[0] == "public"
    assert json.loads((path / "confirmed").read_text())["external_boundary"] == evidence
    assert events.index("durable") < events.index(
        ("systemctl", "stop", admin.ROLLBACK_UNIT + ".timer")
    )


def test_an_old_session_cannot_confirm(transaction, monkeypatch):
    path, _ = transaction
    activate(path, monkeypatch)
    monkeypatch.setattr(admin, "ssh_session_started", lambda: 900)
    with pytest.raises(admin.ManagementError, match="fresh_administration_session_required"):
        admin.confirm(proof())
    assert (path / "pending").exists()


def test_retirement_needs_confirmation_then_removes_the_legacy_path(transaction, monkeypatch):
    path, events = transaction
    activate(path, monkeypatch)
    with pytest.raises(admin.ManagementError, match="management_transaction_pending"):
        admin.retire(COMMIT)
    admin.confirm(after_activation(monkeypatch))
    (path / "wg-sudo-prod.conf").write_text("[Interface]\n")
    monkeypatch.setattr(
        admin,
        "firewall_boundary",
        lambda *sets: events.append("firewall") or admin.TRANSITION_RULES,
    )
    events.clear()
    assert admin.retire(COMMIT) == {
        "profile": "production",
        "retired": "wg-sudo-prod",
        "commit": COMMIT,
    }
    deletes = [
        row for row in events if isinstance(row, tuple) and row[:3] == ("ufw", "--force", "delete")
    ]
    assert sorted(row[3:] for row in deletes) == sorted(rule[1:] for rule in admin.LEGACY_RULES)
    assert ("systemctl", "disable", "--now", "wg-quick@wg-sudo-prod.service") in events
    assert not (path / "wg-sudo-prod.conf").exists()
    assert (path / "retired-wg-sudo-prod.conf").read_text() == "[Interface]\n"
    assert events.index(deletes[-1]) < events.index("durable")


def test_retirement_refuses_without_the_confirmed_policy(transaction, monkeypatch):
    path, events = transaction
    (path / "confirmed").write_text(json.dumps({"profile": "production", "commit": COMMIT}))
    with pytest.raises(admin.ManagementError, match="administration_confirmation_required"):
        admin.retire(COMMIT)
    assert not any(isinstance(row, tuple) and row[0] == "ufw" for row in events)


@pytest.mark.parametrize("operation", ["prepare", "activate", "confirm", "retire", "rollback"])
def test_cli_checks_the_fixed_target_before_any_operation(monkeypatch, capsys, operation):
    seen = []

    def refuse(**kwargs):
        seen.append(kwargs)
        raise ValueError("wrong_vm")

    monkeypatch.setattr(admin, "target", refuse)
    monkeypatch.setattr(admin, operation, lambda *args: pytest.fail("operation reached"))
    monkeypatch.setattr(sys, "argv", ["helper", operation, "--commit", COMMIT])
    assert admin.main() == 1
    assert seen == [{"rollback": operation == "rollback"}]
    assert json.loads(capsys.readouterr().out)["reason"] == "production_management_failed"


def test_legacy_policy_matches_the_live_production_file_byte_for_byte():
    assert hashlib.sha256(admin.LEGACY_POLICY.encode()).hexdigest() == LEGACY_POLICY_SHA256
