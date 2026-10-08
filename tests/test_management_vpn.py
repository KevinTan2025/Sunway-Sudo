import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import textwrap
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


def test_activation_rejects_a_recent_handshake_without_vpn_ssh(monkeypatch):
    monkeypatch.setattr(
        management, "read_private", lambda path: management.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(management.time, "time", lambda: 1000)
    monkeypatch.setattr(management, "run", lambda args: PUBLIC + "\t999")
    monkeypatch.setenv("SSH_CONNECTION", "203.0.113.1 54321 45.77.174.139 22")
    with pytest.raises(management.ManagementError, match="activation_requires_vpn_ssh"):
        management.recent_peer()


@pytest.mark.parametrize("stamp", [0, 879, 1001])
def test_missing_stale_or_future_handshakes_cannot_close_public_admin_access(monkeypatch, stamp):
    monkeypatch.setattr(
        management, "read_private", lambda path: management.server_config(PRIVATE, PUBLIC)
    )
    monkeypatch.setattr(management.time, "time", lambda: 1000)
    monkeypatch.setattr(management, "run", lambda args: PUBLIC + "\t" + str(stamp))
    monkeypatch.setenv("SSH_CONNECTION", "10.204.43.2 54321 10.204.43.1 22")
    with pytest.raises(management.ManagementError, match="management_handshake_stale"):
        management.recent_peer()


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
    (tmp_path / "pending").write_text(json.dumps({"nonce": "current", "started": 900}))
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
