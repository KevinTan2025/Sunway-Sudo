import base64
import importlib.util
import io
import json
import sys
from contextlib import nullcontext
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy"))
spec = importlib.util.spec_from_file_location(
    "production_management_vpn", ROOT / "deploy/production_management_vpn.py"
)
production = importlib.util.module_from_spec(spec)
spec.loader.exec_module(production)
PRIVATE = base64.b64encode(b"p" * 32).decode()
PUBLIC = base64.b64encode(b"q" * 32).decode()
COMMIT = "a" * 40
NONCE = "b" * 32


def test_production_scope_is_separate_from_unchanged_development():
    assert production.PROFILE == "production"
    assert production.STATE == Path("/var/lib/sudo-production-management")
    assert production.ROLLBACK_UNIT == "sudo-production-management-rollback"
    assert production.CONFIG == Path("/etc/wireguard/wg-sudo-prod.conf")
    assert production.common.INTERFACE == "wg-sudo-dev"
    assert production.common.SERVER == "10.204.43.1"
    assert production.common.PORT == 51843
    assert production.common.STATE == Path("/var/lib/sudo-management")
    assert production.common.MAX_HANDSHAKE_AGE_SECONDS == 180


def test_config_has_one_narrow_peer_without_routes_or_hooks():
    content = production.server_config(PRIVATE, PUBLIC)
    assert production.validate_config(content) == (PRIVATE, PUBLIC)
    assert "Address = 10.204.44.1/30" in content
    assert "ListenPort = 51844" in content
    assert "AllowedIPs = 10.204.44.2/32" in content
    assert "PostUp" not in content and "DNS" not in content


@pytest.mark.parametrize(
    "before,after",
    [
        ("10.204.44.1/30", "10.204.43.1/30"),
        ("10.204.44.2/32", "0.0.0.0/0"),
        ("51844", "51843"),
        ("MTU = 1420", "MTU = 1420\nPostUp = unexpected"),
        ("[Peer]", "[DEFAULT]\nAddress = unexpected\n[Peer]"),
        ("MTU = 1420", "MTU = 1420\nMTU = 1420"),
    ],
)
def test_configs_with_dev_scope_expansion_or_hooks_fail(before, after):
    with pytest.raises(production.ManagementError):
        production.validate_config(production.server_config(PRIVATE, PUBLIC).replace(before, after))


def test_policy_is_public_key_only_and_keeps_public_deployment_principal():
    policy = production.ssh_policy()
    assert "AllowUsers root@10.204.44.2/32 sudo-deploy\n" in policy
    assert "Match LocalPort 22\n    DenyUsers root\nMatch all" in policy
    assert "AuthenticationMethods publickey\n" in policy
    assert "PasswordAuthentication no\n" in policy
    assert "KbdInteractiveAuthentication no\n" in policy
    assert "10.204.43" not in policy


@pytest.mark.parametrize("operation", ["prepare", "activate", "confirm", "rollback"])
def test_cli_checks_fixed_target_before_an_operation(monkeypatch, capsys, operation):
    seen = []

    def refuse(**kwargs):
        seen.append(kwargs)
        raise ValueError("wrong_vm")

    monkeypatch.setattr(production, "target", refuse)
    monkeypatch.setattr(production, operation, lambda *args: pytest.fail("operation reached"))
    monkeypatch.setattr(sys, "argv", ["helper", operation, "--commit", COMMIT])
    assert production.main() == 1
    assert seen == [{"rollback": operation == "rollback"}]
    assert json.loads(capsys.readouterr().out)["reason"] == "production_management_failed"


def test_rollback_guard_does_not_depend_on_data_mount_or_release(monkeypatch):
    calls = []
    monkeypatch.setattr(
        production.runtime_profile, "validate_platform", lambda: calls.append("platform")
    )
    monkeypatch.setattr(
        production.runtime_profile, "mirror_system_identity", lambda: calls.append("system")
    )
    monkeypatch.setattr(production.runtime_profile, "mirror_identity", lambda: calls.append("data"))
    monkeypatch.setattr(
        production.runtime_profile, "managed_release", lambda *_: pytest.fail("release guard")
    )
    production.target(rollback=True)
    assert calls == ["platform", "system"]
    calls.clear()
    production.target()
    assert calls == ["platform", "data"]


@pytest.fixture
def handshake(monkeypatch):
    monkeypatch.setattr(
        production, "read_private", lambda _: production.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(production, "run", lambda _: PUBLIC + "\t1000")
    monkeypatch.setenv("SSH_CONNECTION", "10.204.44.2 54321 10.204.44.1 2222")


@pytest.mark.parametrize("age", [0, 119, 120, 179.999])
def test_real_peer_can_use_existing_key_until_rejection_boundary(monkeypatch, handshake, age):
    monkeypatch.setattr(production.time, "time", lambda: 1000 + age)
    production.recent_peer(confirm_port=True)


@pytest.mark.parametrize("age", [-1, 180, 181])
def test_future_or_expired_handshake_fails(monkeypatch, handshake, age):
    monkeypatch.setattr(production.time, "time", lambda: 1000 + age)
    with pytest.raises(production.ManagementError, match="management_handshake_stale"):
        production.recent_peer()


@pytest.mark.parametrize(
    "session",
    [
        "10.204.43.2 54321 10.204.43.1 2222",
        "203.0.113.1 54321 89.23.82.43 2222",
        "10.204.44.2 54321 89.23.82.43 2222",
        "10.204.44.3 54321 10.204.44.1 2222",
    ],
)
def test_private_address_checks_cannot_be_replaced_by_good_handshake(
    monkeypatch, handshake, session
):
    monkeypatch.setattr(production.time, "time", lambda: 1050)
    monkeypatch.setenv("SSH_CONNECTION", session)
    with pytest.raises(production.ManagementError, match="activation_requires_vpn_ssh"):
        production.recent_peer(confirm_port=True)


def test_port_22_can_activate_but_cannot_confirm(monkeypatch, handshake):
    monkeypatch.setattr(production.time, "time", lambda: 1050)
    monkeypatch.setenv("SSH_CONNECTION", "10.204.44.2 54321 10.204.44.1 22")
    production.recent_peer()
    with pytest.raises(
        production.ManagementError, match="confirmation_requires_private_admin_port"
    ):
        production.recent_peer(confirm_port=True)


def proof():
    return {
        "nonce": NONCE,
        "observed_at": 999,
        "origin": "89.23.82.43",
        "public_root_key_auth_denied": True,
        "public_admin_port_closed": True,
        "origin_ipv6": "2a0f:1cc6:bab1::43",
        "public_ipv6_root_key_auth_denied": True,
        "public_ipv6_admin_port_closed": True,
    }


@pytest.mark.parametrize(
    "change",
    [
        {"origin": "45.77.174.139"},
        {"nonce": "c" * 32},
        {"observed_at": 899},
        {"observed_at": 939},
        {"observed_at": 1001},
        {"observed_at": float("nan")},
        {"observed_at": float("inf")},
        {"observed_at": True},
        {"public_root_key_auth_denied": False},
        {"public_admin_port_closed": False},
        {"origin_ipv6": "::1"},
        {"public_ipv6_root_key_auth_denied": False},
        {"public_ipv6_admin_port_closed": False},
        {"extra": True},
    ],
)
def test_confirmation_requires_current_production_negative_evidence(monkeypatch, change):
    monkeypatch.setattr(production.time, "time", lambda: 1000)
    pending = {"nonce": NONCE, "started": 900}
    evidence = proof()
    production.public_boundary_proof(evidence, pending)
    evidence.update(change)
    with pytest.raises(production.ManagementError, match="fresh_external_boundary_proof_required"):
        production.public_boundary_proof(evidence, pending)


def rules():
    return (
        "ufw allow 22/tcp\nufw allow 80/tcp\nufw allow 443/tcp\n"
        "ufw allow 51844/udp\n"
        "ufw allow in on wg-sudo-prod to 10.204.44.1 port 2222 proto tcp"
    )


def ipv6_status():
    return "\n".join(
        f"{port} (v6) ALLOW IN Anywhere (v6)"
        for port in ("22/tcp", "80/tcp", "443/tcp", "51844/udp")
    )


def ipv6_chain():
    return "\n".join(
        f"-A ufw6-user-input -p {protocol} -m {protocol} --dport {port} -j ACCEPT"
        for port, protocol in (("22", "tcp"), ("80", "tcp"), ("443", "tcp"), ("51844", "udp"))
    )


@pytest.mark.parametrize("change", ["", "ufw allow 2222/tcp", "ufw allow 51843/udp"])
def test_firewall_is_exact_not_additive_to_unknown_policy(monkeypatch, change):
    monkeypatch.setattr(
        production, "read_private", lambda _: production.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(production.runtime_profile, "root_file", lambda *_, **__: b"IPV6=yes\n")

    def run(args):
        if args[0] == "ip6tables":
            return ipv6_chain()
        if args[1] == "status":
            return (
                "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
                + ipv6_status()
            )
        return rules() + ("\n" + change if change else "")

    monkeypatch.setattr(production, "run", run)
    if change:
        with pytest.raises(production.ManagementError, match="unexpected_management_firewall_rule"):
            production.firewall_boundary()
    else:
        production.firewall_boundary()


def test_inactive_firewall_cannot_activate(monkeypatch):
    monkeypatch.setattr(production, "run", lambda _: "Status: inactive")
    with pytest.raises(production.ManagementError, match="management_firewall_not_enforcing"):
        production.firewall_boundary()


def effective_output(denied=True):
    return (
        "allowusers root@10.204.44.2/32 sudo-deploy\n"
        + ("denyusers root\n" if denied else "")
        + "pubkeyauthentication yes\npasswordauthentication no\n"
        + "kbdinteractiveauthentication no\nauthenticationmethods publickey\n"
        + "permitrootlogin without-password\n"
    )


def test_effective_policy_checks_public_v4_v6_and_private_admin(monkeypatch):
    commands = []

    def run(args):
        commands.append(args)
        return (
            effective_output(args[-1].endswith("lport=22"))
            if args[0] == "/usr/sbin/sshd"
            else "LISTEN 2222"
        )

    monkeypatch.setattr(production, "run", run)
    production.effective_policy()
    assert len(commands) == 5
    assert "laddr=2a0f:1cc6:bab1::43,lport=22" in commands[1][-1]
    assert "laddr=10.204.44.1,lport=2222" in commands[2][-1]
    assert "user=sudo-deploy," in commands[3][-1]


@pytest.mark.parametrize(
    "before,after",
    [
        ("passwordauthentication no", "passwordauthentication yes"),
        ("authenticationmethods publickey", "authenticationmethods any"),
        ("root@10.204.44.2/32", "root@*"),
        ("denyusers root\n", ""),
    ],
)
def test_effective_policy_rejects_expanded_access(monkeypatch, before, after):
    monkeypatch.setattr(production, "run", lambda _: effective_output().replace(before, after))
    with pytest.raises(production.ManagementError, match="management_ssh_policy_not_enforcing"):
        production.effective_policy()


@pytest.fixture
def transaction(monkeypatch, tmp_path):
    events = []
    monkeypatch.setattr(production, "STATE", tmp_path)
    monkeypatch.setattr(production, "SSH_POLICY", tmp_path / "policy")
    monkeypatch.setattr(production, "read_private", lambda path, **kwargs: path.read_text())
    monkeypatch.setattr(production, "write", lambda path, content, mode: path.write_text(content))
    monkeypatch.setattr(production, "directory", lambda _: None)
    monkeypatch.setattr(production, "transaction_lock", nullcontext)
    monkeypatch.setattr(production, "recent_peer", lambda **_: events.append("private-peer"))
    monkeypatch.setattr(production, "firewall_boundary", lambda: events.append("firewall"))
    monkeypatch.setattr(production, "effective_policy", lambda: events.append("effective"))
    monkeypatch.setattr(production, "sync_state", lambda: events.append("durable"))
    monkeypatch.setattr(production, "ssh_session_started", lambda: 950)
    monkeypatch.setattr(production.time, "time", lambda: 1000)
    (tmp_path / "pending").write_text(
        json.dumps(
            {
                "profile": "production",
                "commit": COMMIT,
                "nonce": NONCE,
                "started": 900,
            }
        )
    )
    (tmp_path / "policy").write_text(production.ssh_policy())

    def run(args):
        events.append(tuple(args))
        return "loaded" if "--property=LoadState" in args else ""

    monkeypatch.setattr(production, "run", run)
    return tmp_path, events


def test_confirmation_commits_atomically_before_stopping_rollback(transaction):
    path, events = transaction
    assert production.confirm(proof()) == {
        "profile": "production",
        "ssh_restricted": True,
        "confirmed": True,
    }
    assert not (path / "pending").exists()
    assert json.loads((path / "confirmed").read_text())["external_boundary"] == proof()
    assert events.index("durable") < events.index(
        ("systemctl", "stop", production.ROLLBACK_UNIT + ".timer")
    )
    assert production.rollback_locked() is False


@pytest.mark.parametrize("profile", ["development", "mirror-development", "ci-reduced", None])
def test_dev_or_unknown_transaction_is_never_confirmed_or_rolled_back(transaction, profile):
    path, events = transaction
    value = json.loads((path / "pending").read_text())
    value["profile"] = profile
    (path / "pending").write_text(json.dumps(value))
    for operation in (production.rollback_locked, lambda: production.confirm(proof())):
        with pytest.raises(
            production.ManagementError, match="management_transaction_profile_mismatch"
        ):
            operation()
    assert (path / "pending").exists()
    assert not any(isinstance(event, tuple) for event in events)


def test_old_private_session_does_not_confirm(transaction, monkeypatch):
    path, _ = transaction
    monkeypatch.setattr(production, "ssh_session_started", lambda: 900)
    with pytest.raises(production.ManagementError, match="fresh_private_admin_session_required"):
        production.confirm(proof())
    assert (path / "pending").exists()


def test_rollback_restores_previous_policy_and_keeps_wireguard(transaction):
    path, events = transaction
    (path / "previous-ssh-policy").write_text("previous policy")
    assert production.rollback_locked() is True
    assert (path / "policy").read_text() == "previous policy"
    assert not (path / "pending").exists()
    assert ("/usr/sbin/sshd", "-t") in events
    assert ("systemctl", "reload", "ssh.service") in events
    assert not any(isinstance(row, tuple) and ("ufw" in row or "wg" in row) for row in events)


def test_rollback_refuses_concurrent_policy_changes(transaction):
    path, _ = transaction
    (path / "policy").write_text("unexpected policy")
    with pytest.raises(production.ManagementError, match="management_policy_changed"):
        production.rollback_locked()
    assert (path / "pending").exists()


def test_cancellation_before_commit_rolls_back_under_lock(transaction, monkeypatch):
    path, events = transaction

    def interrupted(*_):
        raise KeyboardInterrupt

    monkeypatch.setattr(production.os, "replace", interrupted)
    with pytest.raises(KeyboardInterrupt):
        production.confirm(proof())
    assert not (path / "pending").exists()
    assert not (path / "policy").exists()
    assert not any(isinstance(row, tuple) and "stop" in row for row in events)


def test_cancellation_after_commit_preserves_verified_access(transaction, monkeypatch):
    path, _ = transaction

    def interrupted(*_):
        raise KeyboardInterrupt

    monkeypatch.setattr(production, "run", interrupted)
    with pytest.raises(KeyboardInterrupt):
        production.confirm(proof())
    assert not (path / "pending").exists()
    assert (path / "confirmed").exists()
    assert (path / "policy").read_text() == production.ssh_policy()


def test_activation_arms_independent_watchdog_before_policy_change(transaction, monkeypatch):
    path, events = transaction
    (path / "pending").unlink()
    (path / "policy").unlink()
    source = path / "source/production_management_vpn.py"
    monkeypatch.setattr(production, "stable_source", lambda _: source)
    monkeypatch.setattr(production.secrets, "token_hex", lambda _: NONCE)

    def run(args):
        events.append(tuple(args))
        return "inactive" if "--property=ActiveState" in args else ""

    monkeypatch.setattr(production, "run", run)
    result = production.activate(source, COMMIT)
    assert result["nonce"] == NONCE and result["rollback_seconds"] == 300
    assert json.loads((path / "pending").read_text())["profile"] == "production"
    watchdog = next(row for row in events if isinstance(row, tuple) and row[0] == "systemd-run")
    assert "--unit=sudo-production-management-rollback" in watchdog
    assert "--on-active=300s" in watchdog
    assert watchdog[-4:] == (str(source), "rollback", "--commit", COMMIT)
    assert events.index(watchdog) < events.index(("systemctl", "reload", "ssh.service"))


def test_activation_failure_restores_open_policy_immediately(transaction, monkeypatch):
    path, _ = transaction
    (path / "pending").unlink()
    (path / "policy").unlink()
    monkeypatch.setattr(production, "stable_source", lambda _: path / "source/helper")

    def run(args):
        return "inactive" if "--property=ActiveState" in args else ""

    def fail():
        raise production.ManagementError("management_ssh_policy_not_enforcing")

    monkeypatch.setattr(production, "run", run)
    monkeypatch.setattr(production, "effective_policy", fail)
    with pytest.raises(production.ManagementError, match="management_ssh_policy_not_enforcing"):
        production.activate(path / "source/helper", COMMIT)
    assert not (path / "pending").exists()
    assert not (path / "policy").exists()


def test_unstable_rollback_source_refused_before_policy_changes(transaction):
    path, _ = transaction
    source = path / "user-writable-helper.py"
    source.write_text("fixture")
    with pytest.raises(production.ManagementError, match="unexpected_rollback_source"):
        production.stable_source(source)


def test_confirm_input_rejects_duplicate_fields(monkeypatch, capsys):
    monkeypatch.setattr(production, "target", lambda **_: None)
    monkeypatch.setattr(
        production, "confirm", lambda *_: pytest.fail("duplicate reached confirmation")
    )
    monkeypatch.setattr(sys, "argv", ["helper", "confirm", "--commit", COMMIT])
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"nonce":"a","nonce":"b"}'))
    assert production.main() == 1
    assert json.loads(capsys.readouterr().out)["reason"] == "production_management_failed"


@pytest.mark.parametrize(
    "config", [b"IPV6=no\n", b"", b"IPV6=yes\nIPV6=no\n", b"IPV6=yes\nIPV6=yes\n"]
)
def test_ipv6_cannot_be_disabled_or_have_ambiguous_settings(monkeypatch, config):
    monkeypatch.setattr(production.runtime_profile, "root_file", lambda *_, **__: config)
    monkeypatch.setattr(
        production, "run", lambda _: pytest.fail("disabled v6 reached packet checks")
    )
    with pytest.raises(production.ManagementError, match="management_ipv6_firewall_disabled"):
        production.ipv6_firewall_boundary(ipv6_status())


@pytest.mark.parametrize(
    "status,chain,reason",
    [
        (
            ipv6_status().replace("22/tcp (v6) ALLOW IN Anywhere (v6)", ""),
            ipv6_chain(),
            "management_ipv6_rule_missing",
        ),
        (
            ipv6_status() + "\n2222/tcp (v6) ALLOW IN Anywhere (v6)",
            ipv6_chain(),
            "unexpected_management_ipv6_rule",
        ),
        (
            ipv6_status(),
            ipv6_chain().replace("--dport 22 ", "--dport 2222 "),
            "unexpected_management_ipv6_chain",
        ),
        (ipv6_status(), "", "management_ipv6_chain_missing"),
        (
            ipv6_status(),
            ipv6_chain() + "\n-A ufw6-user-input -j ACCEPT",
            "unexpected_management_ipv6_chain",
        ),
    ],
)
def test_ipv6_requires_real_packet_rules_not_only_display(monkeypatch, status, chain, reason):
    monkeypatch.setattr(production.runtime_profile, "root_file", lambda *_, **__: b"IPV6=yes\n")
    monkeypatch.setattr(production, "run", lambda _: chain)
    with pytest.raises(production.ManagementError, match=reason):
        production.ipv6_firewall_boundary(status)


def test_ipv6_exact_chain_accepts_ufw_comments(monkeypatch):
    monkeypatch.setattr(production.runtime_profile, "root_file", lambda *_, **__: b'IPV6="yes"\n')
    monkeypatch.setattr(
        production,
        "run",
        lambda _: (
            "-N ufw6-user-input\n"
            + ipv6_chain().replace(
                "--dport 51844", '--dport 51844 -m comment --comment "SUDO production WireGuard"'
            )
        ),
    )
    production.ipv6_firewall_boundary(ipv6_status())


@pytest.mark.parametrize(
    "missing", ["origin_ipv6", "public_ipv6_root_key_auth_denied", "public_ipv6_admin_port_closed"]
)
def test_ipv4_only_probe_cannot_confirm_management(monkeypatch, missing):
    monkeypatch.setattr(production.time, "time", lambda: 1000)
    evidence = proof()
    evidence.pop(missing)
    with pytest.raises(production.ManagementError, match="fresh_external_boundary_proof_required"):
        production.public_boundary_proof(evidence, {"nonce": NONCE, "started": 900})


def test_cleanup_failure_is_reported_as_committed_with_work_pending(transaction, monkeypatch):
    path, _ = transaction

    def fail(_):
        raise production.ManagementError("management_command_failed")

    monkeypatch.setattr(production, "run", fail)
    result = production.confirm(proof())
    assert result == {
        "profile": "production",
        "confirmed": True,
        "cleanup_pending": True,
        "reason": "confirmation_cleanup_unverified",
    }
    assert (path / "confirmed").exists() and not (path / "pending").exists()
    assert production.rollback_locked() is False


def test_prepare_only_adds_separate_tunnel_and_does_not_restrict_ssh(monkeypatch, tmp_path):
    commands = []
    config = tmp_path / "wg-sudo-prod.conf"
    policy = tmp_path / "ssh-policy"
    monkeypatch.setattr(production, "CONFIG", config)
    monkeypatch.setattr(production, "STATE", tmp_path / "state")
    monkeypatch.setattr(production, "SSH_POLICY", policy)
    monkeypatch.setattr(production, "directory", lambda _: None)
    monkeypatch.setattr(production, "write", lambda path, content, mode: path.write_text(content))

    def run(args, **kwargs):
        commands.append(args)
        if args == ["/usr/bin/wg", "genkey"]:
            return PRIVATE
        if args == ["/usr/bin/wg", "pubkey"]:
            return PUBLIC
        return ""

    monkeypatch.setattr(production, "run", run)
    result = production.prepare(PUBLIC)
    assert result["ssh_restricted"] is False
    assert config.read_text() == production.server_config(PRIVATE, PUBLIC)
    assert not policy.exists()
    assert ["systemctl", "enable", "--now", "wg-quick@wg-sudo-prod.service"] in commands
    assert not any(
        "ssh.service" in command or "enable" in command and "ufw" in command for command in commands
    )


def test_production_peer_is_not_silently_rotated(monkeypatch, tmp_path):
    config = tmp_path / "wg-sudo-prod.conf"
    config.write_text(production.server_config(PRIVATE, PUBLIC))
    monkeypatch.setattr(production, "CONFIG", config)
    monkeypatch.setattr(production, "STATE", tmp_path / "state")
    monkeypatch.setattr(production, "directory", lambda _: None)
    monkeypatch.setattr(production, "read_private", lambda path: path.read_text())
    commands = []
    monkeypatch.setattr(production, "run", lambda command, **_: commands.append(command))
    with pytest.raises(production.ManagementError, match="management_peer_changed"):
        production.prepare(base64.b64encode(b"r" * 32).decode())
    assert not any(command[0] in ("modprobe", "ufw", "systemctl") for command in commands)
    assert config.read_text() == production.server_config(PRIVATE, PUBLIC)


def test_stable_source_refuses_dependencies_imported_from_another_directory(transaction):
    path, _ = transaction
    source = path / "source/production_management_vpn.py"
    source.parent.mkdir()
    source.write_text("fixture source")
    with pytest.raises(production.ManagementError, match="unexpected_rollback_dependency"):
        production.stable_source(source)
