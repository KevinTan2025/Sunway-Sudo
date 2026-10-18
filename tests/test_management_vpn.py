import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import textwrap
import types
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
spec = importlib.util.spec_from_file_location("management_vpn", ROOT / "deploy/management_vpn.py")
management = importlib.util.module_from_spec(spec)
spec.loader.exec_module(management)
PRIVATE = base64.b64encode(b"p" * 32).decode()
PUBLIC = base64.b64encode(b"q" * 32).decode()


def test_management_config_is_exact_and_does_not_offer_network_forwarding():
    content = management.server_config(PRIVATE, PUBLIC)
    assert management.validate_config(content) == (PRIVATE, PUBLIC)
    assert "AllowedIPs = 10.204.43.2/32" in content
    assert "Address = 10.204.43.1/30" in content
    assert "PostUp" not in content and "DNS" not in content


@pytest.mark.parametrize(
    "value", ["", "A" * 44, "x\n" + PUBLIC, base64.b64encode(bytes(32)).decode()]
)
def test_invalid_keys_are_rejected_without_echoing_the_key(value):
    with pytest.raises(management.ManagementError) as error:
        management.key(value)
    assert str(error.value) == "invalid_wireguard_key"


@pytest.mark.parametrize(
    "change",
    [
        ("10.204.43.2/32", "0.0.0.0/0"),
        ("MTU = 1420", "MTU = 1420\nPostUp = arbitrary-command"),
        ("[Peer]", "[DEFAULT]\nPrivateKey = forbidden\n[Peer]"),
        ("ListenPort = 51843", "ListenPort = 51843\nListenPort = 22"),
    ],
)
def test_restored_config_rejects_changed_scope_hooks_and_duplicates(change):
    content = management.server_config(PRIVATE, PUBLIC).replace(*change)
    with pytest.raises(management.ManagementError):
        management.validate_config(content)


def test_public_deployment_and_private_administration_have_distinct_rules():
    policy = management.ssh_policy()
    assert "Port 22\nPort 2222\n" in policy
    assert "AllowUsers root@10.204.43.2/32 sudo-dev@10.204.43.2/32 sudo-deploy\n" in policy
    assert "Match LocalPort 22\n    DenyUsers root sudo-dev\nMatch all\n" in policy
    assert "root@*" not in policy and "sudo-dev@*" not in policy
    assert management.ssh_policy("ci-reduced").endswith(
        "AllowUsers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\n"
    )


@pytest.mark.parametrize("split", [True, False])
def test_effective_policy_accepts_exact_sshd_principals_in_both_output_formats(monkeypatch, split):
    allowed = (f"root@{management.CLIENT}/32", f"sudo-dev@{management.CLIENT}/32", "sudo-deploy")
    denied = ("root", "sudo-dev")
    output = "port 22\nport 2222\n"
    for keyword, principals in (("allowusers", allowed), ("denyusers", denied)):
        output += (
            "".join(f"{keyword} {principal}\n" for principal in principals)
            if split
            else keyword + " " + " ".join(principals) + "\n"
        )
    calls = []

    def run(args):
        calls.append(args)
        return output if args[0] == "/usr/sbin/sshd" else "LISTEN 0 128 0.0.0.0:2222"

    monkeypatch.setattr(management, "run", run)
    management.effective_policy()
    assert len([args for args in calls if args[0] == "/usr/sbin/sshd"]) == 2
    assert all("laddr=45.77.174.139,lport=22" in args[-1] for args in calls[:-1])
    assert calls[-1] == ["ss", "-H", "-ltn", "sport = :2222"]


@pytest.mark.parametrize("split", [True, False])
def test_recovery_policy_accepts_exact_nat_principals_without_denials(split):
    allowed = ("root@10.0.2.2/32", "sudo-dev@10.0.2.2/32", "sudo-deploy")
    output = (
        "\n".join("allowusers " + principal for principal in reversed(allowed))
        if split
        else "allowusers " + " ".join(allowed)
    )
    management.validate_ssh_users(output, allowed=allowed)


@pytest.mark.parametrize(
    "changed",
    [
        "allowusers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy intruder",
        "allowusers root sudo-dev@10.0.2.2/32 sudo-deploy",
        "allowusers root@10.0.2.0/24 sudo-dev@10.0.2.2/32 sudo-deploy",
        "allowusers root@10.0.2.2/32 sudo-dev@* sudo-deploy",
        "allowusers root@10.0.2.2/32 sudo-dev@10.0.2.2/32",
        "allowusers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy sudo-deploy",
        "allowusers root@10.0.2.2/32\nallowusers sudo-dev@10.0.2.2/32\nallowusers sudo-deploy\nallowusers sudo-deploy",
        "allowusers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\nallowusers",
        "allowusers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\ndenyusers root",
        "allowusers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\ndenyusers",
        "allowusers=root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy",
        "allowusers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\nAllowUsers intruder",
        "allowusers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\ndenyusers=intruder",
        "allowusers root@10.0.2.2/32,sudo-dev@10.0.2.2/32,sudo-deploy",
        "allowusers root@10.0.2.2/32 sudo-dev@10.0.2.2/32 sudo-deploy\x00",
    ],
)
def test_effective_principal_validation_rejects_expansion_duplicates_and_malformed_output(changed):
    with pytest.raises(management.ManagementError, match="unexpected_effective_ssh_users"):
        management.validate_ssh_users(
            changed, allowed=("root@10.0.2.2/32", "sudo-dev@10.0.2.2/32", "sudo-deploy")
        )


@pytest.mark.parametrize(
    "denied",
    ["", "denyusers root", "denyusers root sudo-dev intruder", "denyusers root sudo-dev root"],
)
def test_development_policy_rejects_missing_expanded_or_duplicate_denials(monkeypatch, denied):
    output = f"allowusers root@{management.CLIENT}/32 sudo-dev@{management.CLIENT}/32 sudo-deploy\n{denied}"
    monkeypatch.setattr(management, "run", lambda args: output)
    with pytest.raises(management.ManagementError, match="public_admin_policy_not_enforcing"):
        management.effective_policy()


@pytest.mark.parametrize(
    "error,reason,error_type",
    [
        (
            AssertionError("management_peer_scope_changed"),
            "management_peer_scope_changed",
            "AssertionError",
        ),
        (AssertionError("private-key-material"), "management_validation_failed", "AssertionError"),
        (
            management.ManagementError("unexpected_effective_ssh_users"),
            "unexpected_effective_ssh_users",
            "ManagementError",
        ),
        (
            subprocess.TimeoutExpired(["wg", "private-key-material"], 1),
            "management_validation_failed",
            "TimeoutExpired",
        ),
        (
            type("private_key_material", (Exception,), {})("private-key-material"),
            "management_validation_failed",
            "Exception",
        ),
    ],
)
def test_actual_management_heredoc_emits_only_bounded_failure_json(
    monkeypatch, capsys, error, reason, error_type
):
    script = (ROOT / "scripts/ci_recovery_guest.sh").read_text()
    heredoc = script.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    profile = types.ModuleType("runtime_profile")

    def reject(*args):
        raise error

    profile.validate_profile = reject
    monkeypatch.setitem(sys.modules, "runtime_profile", profile)
    monkeypatch.setitem(sys.modules, "management_vpn", management)
    monkeypatch.setattr(sys, "argv", ["-", "management-fixture", "a" * 40, str(ROOT)])
    monkeypatch.setattr(sys, "path", sys.path.copy())
    with pytest.raises(SystemExit) as exit_error:
        exec(compile(heredoc, "<stdin>", "exec"), {})
    assert exit_error.value.code == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert captured.err == ""
    assert set(payload) == {"result", "reason", "error_type", "script_line"}
    assert payload["result"] == "failed"
    assert payload["reason"] == reason and payload["error_type"] == error_type
    assert 1 <= payload["script_line"] <= len(heredoc.splitlines())
    assert "private-key-material" not in captured.out
    assert "private_key_material" not in captured.out


def test_activation_rejects_a_recent_handshake_without_vpn_ssh(monkeypatch):
    monkeypatch.setattr(
        management, "read_private", lambda path: management.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(management.time, "time", lambda: 1000)
    monkeypatch.setattr(management, "run", lambda args: PUBLIC + "\t999")
    monkeypatch.setenv("SSH_CONNECTION", "203.0.113.1 54321 45.77.174.139 22")
    with pytest.raises(management.ManagementError, match="activation_requires_vpn_ssh"):
        management.recent_peer()


@pytest.mark.parametrize("age", [0, 119.999, 120, 121, 150, 179.999])
@pytest.mark.parametrize("port,confirm", [(22, False), (2222, True)])
def test_authenticated_private_ssh_remains_valid_during_wireguard_rekey(
    monkeypatch, age, port, confirm
):
    monkeypatch.setattr(
        management, "read_private", lambda path: management.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(management.time, "time", lambda: 1000 + age)
    monkeypatch.setattr(management, "run", lambda args: PUBLIC + "\t1000")
    monkeypatch.setenv("SSH_CONNECTION", f"10.204.43.2 54321 10.204.43.1 {port}")

    management.recent_peer(confirm_port=confirm)


@pytest.mark.parametrize("stamp", [0, 819, 820, 1001])
def test_missing_stale_or_future_handshakes_cannot_close_public_admin_access(monkeypatch, stamp):
    monkeypatch.setattr(
        management, "read_private", lambda path: management.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(management.time, "time", lambda: 1000)
    monkeypatch.setattr(management, "run", lambda args: PUBLIC + "\t" + str(stamp))
    monkeypatch.setenv("SSH_CONNECTION", "10.204.43.2 54321 10.204.43.1 22")
    with pytest.raises(management.ManagementError, match="management_handshake_stale"):
        management.recent_peer()


@pytest.mark.parametrize(
    "rows",
    ["", PRIVATE + "\t850", PUBLIC + "\t850\n" + PRIVATE + "\t850", PUBLIC + "\tunknown"],
)
def test_rekey_grace_still_requires_one_known_peer_with_a_handshake(monkeypatch, rows):
    monkeypatch.setattr(
        management, "read_private", lambda path: management.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(management.time, "time", lambda: 1000)
    monkeypatch.setattr(management, "run", lambda args: rows)
    monkeypatch.setenv("SSH_CONNECTION", "10.204.43.2 54321 10.204.43.1 2222")

    with pytest.raises(management.ManagementError, match="management_handshake_missing"):
        management.recent_peer(confirm_port=True)


@pytest.mark.parametrize(
    "session",
    [
        "203.0.113.1 54321 45.77.174.139 2222",
        "10.204.43.3 54321 10.204.43.1 2222",
        "10.204.43.2 54321 45.77.174.139 2222",
    ],
)
def test_rekey_grace_still_requires_the_exact_private_ssh_connection(monkeypatch, session):
    monkeypatch.setattr(
        management, "read_private", lambda path: management.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(management.time, "time", lambda: 1000)
    monkeypatch.setattr(management, "run", lambda args: PUBLIC + "\t850")
    monkeypatch.setenv("SSH_CONNECTION", session)

    with pytest.raises(management.ManagementError, match="activation_requires_vpn_ssh"):
        management.recent_peer(confirm_port=True)


def test_confirmation_rejects_a_previous_vpn_connection_on_port_22(monkeypatch):
    monkeypatch.setattr(
        management, "read_private", lambda path: management.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(management.time, "time", lambda: 1000)
    monkeypatch.setattr(management, "run", lambda args: PUBLIC + "\t999")
    monkeypatch.setenv("SSH_CONNECTION", "10.204.43.2 54321 10.204.43.1 22")
    with pytest.raises(
        management.ManagementError, match="confirmation_requires_private_admin_port"
    ):
        management.recent_peer(confirm_port=True)


@pytest.mark.parametrize(
    "change",
    [
        {"nonce": "previous-transaction"},
        {"observed_at": 899},
        {"observed_at": 939},
        {"observed_at": 1001},
        {"public_root_key_auth_denied": False},
        {"public_admin_port_closed": False},
        {"origin": "151.158.198.58"},
        {"origin": "89.23.82.43"},
    ],
)
def test_confirmation_requires_current_external_negative_probes(monkeypatch, change):
    monkeypatch.setattr(management.time, "time", lambda: 1000)
    pending = {"nonce": "current", "started": 900}
    proof = {
        "nonce": "current",
        "observed_at": 999,
        "origin": "45.77.174.139",
        "public_root_key_auth_denied": True,
        "public_admin_port_closed": True,
    }
    management.public_boundary_proof(proof, pending)
    proof.update(change)
    with pytest.raises(management.ManagementError, match="fresh_external_boundary_proof_required"):
        management.public_boundary_proof(proof, pending)


@pytest.mark.parametrize(
    "status, extra",
    [
        ("Status: inactive", ""),
        ("Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)", ""),
        (
            "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)",
            "ufw allow 2222/tcp",
        ),
        (
            "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)",
            "ufw allow from 203.0.113.0/24",
        ),
    ],
)
def test_broad_or_disabled_firewalls_cannot_close_public_administration(monkeypatch, status, extra):
    added = "\n".join(
        [
            "ufw allow 22/tcp",
            "ufw allow 80/tcp",
            "ufw allow 443/tcp",
            "ufw allow 51843/udp",
            "ufw allow in on wg-sudo-dev to 10.204.43.1 port 2222 proto tcp",
            extra,
        ]
    )
    monkeypatch.setattr(management, "run", lambda args: status if args[1] == "status" else added)
    with pytest.raises(management.ManagementError):
        management.firewall_boundary()


@pytest.fixture
def confirmation(monkeypatch, tmp_path):
    events = []
    monkeypatch.setattr(management, "STATE", tmp_path)
    monkeypatch.setattr(management, "SSH_POLICY", tmp_path / "policy")
    (tmp_path / "pending").write_text(
        json.dumps({"profile": "development", "nonce": "current", "started": 900})
    )
    (tmp_path / "policy").write_text(management.ssh_policy())
    monkeypatch.setattr(management, "read_private", lambda path: path.read_text())
    monkeypatch.setattr(management, "recent_peer", lambda **kwargs: events.append("fresh-port"))
    monkeypatch.setattr(management, "ssh_session_started", lambda: 950)
    monkeypatch.setattr(
        management, "public_boundary_proof", lambda *args: events.append("external-probes")
    )
    monkeypatch.setattr(management, "firewall_boundary", lambda: events.append("firewall"))
    monkeypatch.setattr(management, "effective_policy", lambda: events.append("effective-policy"))
    monkeypatch.setattr(management, "write", lambda path, content, mode: path.write_text(content))
    monkeypatch.setattr(management, "sync_state", lambda: events.append("durable-confirmation"))

    @contextmanager
    def lock():
        events.append("lock")
        yield
        events.append("unlock")

    monkeypatch.setattr(management, "transaction_lock", lock)

    def run(args):
        events.append(tuple(args))
        return "loaded" if "--property=LoadState" in args else ""

    monkeypatch.setattr(management, "run", run)
    return events, tmp_path


def test_confirmation_atomically_commits_before_cancelling_a_waiting_rollback(confirmation):
    events, directory = confirmation
    assert management.confirm({}) == {"ssh_restricted": True, "confirmed": True}
    assert not (directory / "pending").exists()
    assert json.loads((directory / "confirmed").read_text())["nonce"] == "current"
    assert events[0] == "lock" and events[-1] == "unlock"
    timer = events.index(("systemctl", "stop", "sudo-management-rollback.timer"))
    service = events.index(("systemctl", "stop", "sudo-management-rollback.service"))
    assert (
        events.index("external-probes")
        < events.index("durable-confirmation")
        < timer
        < service
        < events.index("unlock")
    )


@pytest.mark.parametrize(
    "error",
    [management.ManagementError("test_service_failure"), KeyboardInterrupt(), SystemExit(143)],
)
def test_confirmation_cancellation_after_atomic_commit_retains_verified_access(
    confirmation, monkeypatch, error
):
    events, directory = confirmation

    def run(args):
        if "--property=LoadState" in args:
            raise error
        return ""

    monkeypatch.setattr(management, "run", run)
    with pytest.raises(type(error)):
        management.confirm({})
    assert not (directory / "pending").exists()
    assert (directory / "confirmed").exists()
    assert (directory / "policy").read_text() == management.ssh_policy()
    assert management.rollback_locked() is False


@pytest.mark.parametrize("error", [KeyboardInterrupt(), SystemExit(143)])
def test_cancellation_before_atomic_commit_keeps_pending_or_rolls_back_under_lock(
    confirmation, monkeypatch, error
):
    events, directory = confirmation

    def interrupted(*args):
        raise error

    monkeypatch.setattr(management.os, "replace", interrupted)
    monkeypatch.setattr(management, "rollback_locked", lambda: events.append("rollback-under-lock"))
    with pytest.raises(type(error)):
        management.confirm({})
    assert "rollback-under-lock" in events
    assert (directory / "pending").exists()
    assert not (directory / "confirmed").exists()
    assert not any(isinstance(event, tuple) and "stop" in event for event in events)


def test_a_preexisting_private_session_cannot_cancel_rollback(confirmation, monkeypatch):
    events, directory = confirmation
    monkeypatch.setattr(management, "ssh_session_started", lambda: 899)
    with pytest.raises(management.ManagementError, match="fresh_private_admin_session_required"):
        management.confirm({})
    assert (directory / "pending").exists()
    assert not any(isinstance(event, tuple) and "stop" in event for event in events)


@pytest.mark.parametrize("profile", [None, "mirror-development", "ci-reduced"])
def test_management_transaction_cannot_restore_or_confirm_another_target(confirmation, profile):
    events, directory = confirmation
    pending = directory / "pending"
    pending.write_text(json.dumps({"profile": profile, "nonce": "current", "started": 900}))
    for operation in (management.rollback_locked, lambda: management.confirm({})):
        with pytest.raises(
            management.ManagementError, match="management_transaction_profile_mismatch"
        ):
            operation()
    assert (directory / "policy").read_text() == management.ssh_policy()
    assert pending.exists()
    assert not any(isinstance(event, tuple) for event in events)


def test_rollback_cli_uses_independent_management_identity_guard(monkeypatch, capsys):
    events = []
    monkeypatch.setattr(sys, "argv", ["management_vpn.py", "rollback", "--commit", "a" * 40])
    monkeypatch.setattr(
        management, "validate_development_management_rollback_target", lambda: events.append("host")
    )
    monkeypatch.setattr(
        management, "validate_profile", lambda *args: pytest.fail("data guard used")
    )
    monkeypatch.setattr(management, "rollback", lambda: events.append("rollback") or True)
    assert management.main() == 0
    assert events == ["host", "rollback"]
    assert json.loads(capsys.readouterr().out)["rolled_back"] is True


def test_rollback_cli_refuses_wrong_management_host_before_mutation(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["management_vpn.py", "rollback", "--commit", "a" * 40])

    def reject():
        raise ValueError("wrong_vm")

    monkeypatch.setattr(management, "validate_development_management_rollback_target", reject)
    monkeypatch.setattr(management, "rollback", lambda: pytest.fail("wrong host mutated"))
    assert management.main() == 1
    assert json.loads(capsys.readouterr().out)["reason"] == "management_setup_failed"


@pytest.mark.parametrize("operation", ["prepare", "activate", "confirm"])
def test_management_cli_requires_development_target_before_any_operation(
    monkeypatch, capsys, operation
):
    checked = []
    commit = "a" * 40
    monkeypatch.setattr(sys, "argv", ["management_vpn.py", operation, "--commit", commit])

    def reject(profile, supplied_commit):
        checked.append((profile, supplied_commit))
        raise ValueError("wrong_host")

    monkeypatch.setattr(management, "validate_profile", reject)
    monkeypatch.setattr(management, operation, lambda *args: pytest.fail("unguarded mutation"))
    assert management.main() == 1
    assert checked == [("development", commit)]
    assert json.loads(capsys.readouterr().out)["reason"] == "management_setup_failed"


def test_activation_journal_and_watchdog_bind_the_development_transaction(tmp_path, monkeypatch):
    state = tmp_path / "state"
    source = state / "source/management_vpn.py"
    source.parent.mkdir(parents=True)
    source.write_text("fixture source")
    monkeypatch.setattr(management, "STATE", state)
    monkeypatch.setattr(management, "SSH_POLICY", tmp_path / "policy")
    for name in ("recent_peer", "firewall_boundary", "effective_policy"):
        monkeypatch.setattr(management, name, lambda: None)
    monkeypatch.setattr(management, "directory", lambda path: None)
    monkeypatch.setattr(management, "read_private", lambda path, **kwargs: path.read_text())
    monkeypatch.setattr(management, "write", lambda path, content, mode: path.write_text(content))
    calls = []

    def run(args):
        calls.append(args)
        return "inactive" if "--property=ActiveState" in args else ""

    monkeypatch.setattr(management, "run", run)
    result = management.activate_locked(source, "a" * 40)
    pending = json.loads((state / "pending").read_text())
    assert pending["profile"] == "development"
    assert pending["commit"] == "a" * 40 and pending["nonce"] == result["nonce"]
    watchdog = next(args for args in calls if args[0] == "systemd-run")
    assert watchdog[-5:] == [
        "/usr/bin/python3",
        str(source.resolve()),
        "rollback",
        "--commit",
        "a" * 40,
    ]
    assert "--on-active=300s" in watchdog
    assert (tmp_path / "policy").read_text() == management.ssh_policy("development")


def test_rollback_refuses_changed_current_policy_without_discarding_journal(confirmation):
    events, directory = confirmation
    (directory / "policy").write_text("unmanaged concurrent policy")
    with pytest.raises(management.ManagementError, match="management_policy_changed"):
        management.rollback_locked()
    assert (directory / "pending").exists()
    assert (directory / "policy").read_text() == "unmanaged concurrent policy"
    assert events == []


def test_rollback_requires_private_backup_before_replacing_current_policy(
    confirmation, monkeypatch
):
    events, directory = confirmation
    previous = directory / "previous-ssh-policy"
    previous.write_text("unsafe fixture")

    def read(path):
        if path == previous:
            raise management.ManagementError("unsafe_management_file")
        return path.read_text()

    monkeypatch.setattr(management, "read_private", read)
    with pytest.raises(management.ManagementError, match="unsafe_management_file"):
        management.rollback_locked()
    assert (directory / "pending").exists()
    assert (directory / "policy").read_text() == management.ssh_policy()
    assert events == []


@pytest.mark.skipif(
    sys.platform != "linux", reason="actual Linux flock and root ownership required"
)
def test_actual_root_owned_transaction_lock_serializes_separate_processes():
    command = [sys.executable]
    if os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if (
            not sudo
            or subprocess.run(
                [sudo, "-n", "true"], capture_output=True, timeout=5, check=False
            ).returncode
        ):
            pytest.skip("isolated root-owned lock test requires noninteractive sudo")
        command = [sudo, "-n", sys.executable]
    # Only STATE is redirected to an isolated root-private namespace. All production
    # directory/file ownership checks and the actual flock implementation remain intact.
    worker = textwrap.dedent(r"""
        import sys
        from pathlib import Path
        sys.path.insert(0, sys.argv[1])
        import management_vpn as management
        management.STATE = Path(sys.argv[2])
        print('READY', flush=True)
        with management.transaction_lock():
            print('ACQUIRED', flush=True)
            assert sys.stdin.readline() == 'release\n'
    """)
    coordinator = textwrap.dedent(r"""
        import json, os, select, stat, subprocess, sys, tempfile
        from pathlib import Path
        assert os.geteuid() == 0
        deployment, worker = sys.argv[1:]
        state = Path(tempfile.mkdtemp(prefix='.sudo-management-lock-test-', dir='/var/lib'))
        children = []
        def start():
            process = subprocess.Popen([sys.executable, '-c', worker, deployment, str(state)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, bufsize=0)
            children.append(process)
            return process
        def line(process):
            assert select.select([process.stdout], [], [], 5)[0], 'lock worker timed out'
            return process.stdout.readline().decode().strip()
        def release(process):
            process.stdin.write(b'release\n')
            process.stdin.flush()
            process.wait(timeout=5)
            assert process.returncode == 0, process.stderr.read()
        try:
            first = start()
            assert line(first) == 'READY'
            assert line(first) == 'ACQUIRED'
            locked = (state / 'transaction.lock').lstat()
            assert stat.S_ISREG(locked.st_mode) and locked.st_nlink == 1
            assert locked.st_uid == locked.st_gid == 0 and stat.S_IMODE(locked.st_mode) == 0o600
            second = start()
            assert line(second) == 'READY'
            assert not select.select([second.stdout], [], [], 0.5)[0], 'contender acquired held lock'
            assert second.poll() is None
            release(first)
            assert line(second) == 'ACQUIRED'
            current = (state / 'transaction.lock').lstat()
            assert (locked.st_dev, locked.st_ino) == (current.st_dev, current.st_ino)
            release(second)
            print(json.dumps({'serialized': True, 'same_inode': True, 'root_owned_mode': '0600'}))
        finally:
            for process in children:
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=5)
                for stream in (process.stdin, process.stdout, process.stderr):
                    stream.close()
            assert state.resolve().parent == Path('/var/lib')
            assert state.name.startswith('.sudo-management-lock-test-') and not state.is_symlink()
            assert {item.name for item in state.iterdir()} <= {'transaction.lock'}
            (state / 'transaction.lock').unlink(missing_ok=True)
            state.rmdir()
    """)
    result = subprocess.run(
        [*command, "-c", coordinator, str(ROOT / "deploy"), worker],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "serialized": True,
        "same_inode": True,
        "root_owned_mode": "0600",
    }
