"""Exercise the workflow's artifact/SSH boundary without contacting any server."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import textwrap

import pytest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/development-release.yml"
COMMIT = "a" * 40


def deployment_shell():
    return textwrap.dedent(WORKFLOW.read_text().rsplit("        run: |\n", 1)[1])


def test_workflow_pins_development_target_and_strict_key_identity():
    body = deployment_shell()
    assert "sudo-deploy@45.77.174.139" in body
    assert "89.23.82.43" not in body
    assert "StrictHostKeyChecking=yes" in body
    assert "IdentitiesOnly=yes" in body and "BatchMode=yes" in body
    assert 'UserKnownHostsFile="$RUNNER_TEMP/sudo-ssh/known_hosts"' in body
    assert "ssh-keyscan" not in body and "StrictHostKeyChecking=no" not in body


@pytest.mark.skipif(sys.platform != "linux", reason="actual Actions Bash artifact/SSH invocation")
@pytest.mark.parametrize("tamper", [False, True])
def test_actual_workflow_script_checks_artifact_then_uses_pinned_ssh_and_cleans_keys(
    tmp_path, tamper
):
    assert shutil.which("bash") and shutil.which("sha256sum")
    release = tmp_path / "release"
    release.mkdir()
    filename = f"sudo-{COMMIT}.tar.gz"
    content = b"isolated workflow artifact fixture\n"
    (release / filename).write_bytes(content + (b"tampered" if tamper else b""))
    (release / (filename + ".sha256")).write_text(
        hashlib.sha256(content).hexdigest() + "  " + filename + "\n"
    )
    binaries = tmp_path / "bin"
    binaries.mkdir()
    capture = tmp_path / "ssh-result.json"
    stub = binaries / "ssh"
    stub.write_text(
        "#!/usr/bin/env python3\n"
        + textwrap.dedent("""\
        import hashlib, json, os, pathlib, stat, sys
        args = sys.argv[1:]
        assert args[-2:] == ['sudo-deploy@45.77.174.139', 'deploy ' + os.environ['DEPLOY_COMMIT']]
        for option in ['BatchMode=yes', 'StrictHostKeyChecking=yes', 'IdentitiesOnly=yes']:
            assert option in args
        key = pathlib.Path(args[args.index('-i') + 1])
        known = pathlib.Path(next(arg.split('=', 1)[1] for arg in args if arg.startswith('UserKnownHostsFile=')))
        assert stat.S_IMODE(key.stat().st_mode) == stat.S_IMODE(known.stat().st_mode) == 0o600
        assert key.read_text().strip() == 'test-only-private-key-placeholder'
        assert known.read_text().strip() == '45.77.174.139 test-only-pinned-host-placeholder'
        result = {'destination': args[-2], 'command': args[-1], 'stdin_sha256': hashlib.sha256(sys.stdin.buffer.read()).hexdigest()}
        pathlib.Path(os.environ['CAPTURE']).write_text(json.dumps(result))
    """)
    )
    stub.chmod(0o755)
    result = subprocess.run(
        ["bash", "-c", deployment_shell()],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": str(binaries) + os.pathsep + os.environ["PATH"],
            "RUNNER_TEMP": str(tmp_path),
            "DEPLOY_COMMIT": COMMIT,
            "DEPLOY_PRIVATE_KEY": "test-only-private-key-placeholder",
            "DEPLOY_KNOWN_HOSTS": "45.77.174.139 test-only-pinned-host-placeholder",
            "CAPTURE": str(capture),
        },
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert not (tmp_path / "sudo-ssh/key").exists()
    assert not (tmp_path / "sudo-ssh/known_hosts").exists()
    if tamper:
        assert result.returncode != 0 and not capture.exists()
    else:
        assert result.returncode == 0, result.stderr
        assert json.loads(capture.read_text()) == {
            "destination": "sudo-deploy@45.77.174.139",
            "command": "deploy " + COMMIT,
            "stdin_sha256": hashlib.sha256(content).hexdigest(),
        }
    assert "private-key-placeholder" not in result.stdout + result.stderr
