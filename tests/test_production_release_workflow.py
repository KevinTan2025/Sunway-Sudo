"""Production workflow source selection and forced-command attack boundaries."""

import os
from pathlib import Path
import re
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/production-release.yml"


def test_production_dispatch_never_publishes_or_retargets_development():
    source = WORKFLOW.read_text()
    events = source.split("on:\n", 1)[1].split("\npermissions:", 1)[0]
    assert "  workflow_dispatch:\n" in events
    assert not re.search(r"^  (release|push|pull_request|schedule):", events, re.M)
    assert "contents: read" in source and "contents: write" not in source
    assert "if: github.ref == 'refs/heads/main'" in source
    assert "group: production-deployment" in source
    assert "name: production\n" in source
    assert "secrets.PROD_DEPLOY_SSH_KEY" in source
    assert "secrets.PROD_SSH_KNOWN_HOSTS" in source
    assert "sudo-deploy@89.23.82.43" in source
    assert "ssh -p 53808 -o HostKeyAlias=89.23.82.43 " in source
    assert "45.77.174.139" not in source and "secrets.DEV_" not in source
    assert "needs: [source, build]" in source
    assert "uses: ./.github/workflows/ci.yml" in source
    assert "StrictHostKeyChecking=yes" in source
    assert source.index("sha256sum --check") < source.index("\n          ssh ")


@pytest.fixture
def repository(tmp_path):
    if os.name != "posix" or not shutil.which("bash"):
        pytest.skip("The real Actions Bash/Git command is exercised on Linux")

    def git(*arguments):
        result = subprocess.run(
            ["git", *arguments],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        return result.stdout.strip()

    git("init", "--initial-branch=main")
    (tmp_path / "fixture.txt").write_text("reviewed main\n")
    git("add", "fixture.txt")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "main",
    )
    reviewed = git("rev-parse", "HEAD")
    git("update-ref", "refs/remotes/origin/main", reviewed)
    git("checkout", "-b", "unreviewed")
    (tmp_path / "fixture.txt").write_text("unreviewed branch\n")
    git("add", "fixture.txt")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "branch",
    )
    unrelated = git("rev-parse", "HEAD")
    git("checkout", "main")
    return tmp_path, reviewed, unrelated


@pytest.mark.parametrize("selection", ["reviewed", "unreviewed", "main", "injection", "short"])
def test_workflow_runs_reviewed_full_main_sha_only(repository, selection):
    directory, reviewed, unrelated = repository
    requested = {
        "reviewed": reviewed,
        "unreviewed": unrelated,
        "main": "main",
        "injection": "$(touch should-not-exist)",
        "short": reviewed[:12],
    }[selection]
    source = WORKFLOW.read_text()
    section = source.split("      - id: resolve\n", 1)[1].split("\n  build:", 1)[0]
    script = section.split("        run: |\n", 1)[1]
    script = "\n".join(row[10:] for row in script.splitlines())
    output = directory / "workflow-output"
    result = subprocess.run(
        ["bash", "-c", script],
        cwd=directory,
        capture_output=True,
        text=True,
        timeout=10,
        env={
            **os.environ,
            "SOURCE_REF": requested,
            "RELEASE_VERSION": "v0.3.0-prod.1",
            "GITHUB_OUTPUT": str(output),
        },
    )
    if selection == "reviewed":
        assert result.returncode == 0, result.stderr
        assert output.read_text().splitlines() == ["sha=" + reviewed, "version=v0.3.0-prod.1"]
    else:
        assert result.returncode != 0
        assert not output.exists()
    assert not (directory / "should-not-exist").exists()


@pytest.mark.parametrize(
    "command",
    [
        "",
        "id",
        "deploy " + "a" * 39,
        "deploy " + "A" * 40,
        "deploy " + "a" * 40 + " --profile development",
        "deploy " + "a" * 40 + "; id",
        "deploy " + "a" * 40 + "\n",
        "deploy $(id)",
    ],
)
def test_production_forced_command_rejects_extra_commands_before_sudo(command):
    if os.name != "posix":
        pytest.skip("The real POSIX forced command is exercised on Linux")
    result = subprocess.run(
        ["/bin/sh", str(ROOT / "deploy/production_deploy_entry.sh")],
        env={**os.environ, "SSH_ORIGINAL_COMMAND": command},
        text=True,
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == 2
