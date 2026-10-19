"""Daily upstream fallback and bounded reconciliation without false success."""

from contextlib import contextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
import shlex
import sys
from types import SimpleNamespace

import pytest

from sudo_mirror import cli
from sudo_mirror.database import connect
from sudo_mirror.iso.config import IsoSettings
from sudo_mirror.iso.discovery import Discovery
from sudo_mirror.iso.locks import LockBusy, exclusive_lock
from sudo_mirror.iso.trust import IntegrityError
from sudo_mirror.iso.worker import IsoWorker


DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
DEFERRED = {"status": "deferred", "reason": "execution_lock_busy"}


@pytest.fixture
def configured(tmp_path):
    return IsoSettings(
        staging_root=tmp_path / "staging",
        published_root=tmp_path / "published",
        lock_root=tmp_path / "locks",
        keyrings={"Ubuntu": tmp_path / "ubuntu.gpg", "Debian": tmp_path / "debian.gpg"},
        public_base_url="https://sudo.kevin.moe",
    )


def test_busy_reconciliation_never_reports_or_runs_verification(db_path, configured, monkeypatch):
    worker = IsoWorker(db_path, configured)

    @contextmanager
    def busy(path):
        raise LockBusy("another worker")
        yield

    def forbidden(*args, **kwargs):
        raise AssertionError("Busy reconciliation must leave publication and jobs untouched")

    monkeypatch.setattr("sudo_mirror.iso.worker.exclusive_lock", busy)
    monkeypatch.setattr(worker.publisher, "reconcile_prepared", forbidden)
    monkeypatch.setattr(worker.publisher, "reconcile_current", forbidden)
    monkeypatch.setattr(worker.queue, "recover_expired", forbidden)
    monkeypatch.setattr(worker, "_cleanup", forbidden)
    monkeypatch.setattr(worker.publisher, "prune", forbidden)
    assert worker.reconcile() == DEFERRED


@pytest.mark.skipif(os.name != "posix", reason="Real filesystem contention requires POSIX locks")
def test_real_execution_lock_defers_then_allows_reconciliation(db_path, configured):
    worker = IsoWorker(db_path, configured)
    worker._paths()
    with exclusive_lock(configured.lock_root / "global.lock"):
        assert worker.reconcile() == DEFERRED
    result = worker.reconcile()
    assert result["status"] == "completed"
    assert result["publications"] == []
    assert result["expired_leases"] == result["pruned_generations"] == 0


@pytest.fixture
def local_cli(db_path, configured, monkeypatch):
    monkeypatch.setattr(
        cli.Settings,
        "from_env",
        lambda: SimpleNamespace(db_path=db_path, public_base_url=configured.public_base_url),
    )
    monkeypatch.setattr(IsoSettings, "load", lambda path: configured)
    with connect(db_path, readonly=True) as connection:
        catalog = [row[0] for row in connection.execute("SELECT id FROM releases ORDER BY id")]
    return catalog


def daily_arguments(service=None):
    # Exercise the actual deployed entry's CLI flags, rather than a parallel test command.
    if service is None:
        service = (DEPLOY / "sudo-iso-reconcile.service").read_text()
    command = next(
        line.removeprefix("ExecStart=")
        for line in service.splitlines()
        if line.startswith("ExecStart=")
    )
    arguments = shlex.split(command)
    return ["sudo-mirror", *arguments[arguments.index("sudo_mirror") + 1 :]]


def installed_daily_service(tmp_path, monkeypatch, profile):
    service = tmp_path / "sudo-iso-reconcile.service"
    service.write_bytes((DEPLOY / service.name).read_bytes())
    installer = (DEPLOY / "configure-mirror-runtime.sh").read_text()
    script = installer.split("<<'PYRECONCILE'\n", 1)[1].split("\nPYRECONCILE", 1)[0]
    with monkeypatch.context() as patch:
        patch.setattr(sys, "argv", ["-", profile, str(service)])
        exec(compile(script, "configure-mirror-runtime.sh:PYRECONCILE", "exec"), {})
    return service.read_text()


@pytest.mark.parametrize("profile", ["production", "development", "mirror-development"])
def test_real_host_daily_installation_preserves_full_upstream_fallback(
    tmp_path, monkeypatch, profile
):
    service = installed_daily_service(tmp_path, monkeypatch, profile)
    assert service == (DEPLOY / "sudo-iso-reconcile.service").read_text()
    assert "--check-upstream" in daily_arguments(service)


@pytest.mark.parametrize("fixture", [False, True])
def test_recovery_guest_activation_reconciles_locally_before_fixture_or_refill(
    tmp_path, db_path, configured, monkeypatch, capsys, fixture
):
    # Both recovery activation and configure --activate start this installed unit.
    # Neither step may discover all upstreams before the explicitly selected refill.
    service = installed_daily_service(tmp_path, monkeypatch, "ci-reduced")
    settings = replace(configured, fixture=fixture, fixture_sources={})
    monkeypatch.setattr(
        cli.Settings,
        "from_env",
        lambda: SimpleNamespace(db_path=db_path, public_base_url=settings.public_base_url),
    )
    monkeypatch.setattr(IsoSettings, "load", lambda path: settings)

    def forbidden(*args, **kwargs):
        pytest.fail("Recovery activation must not discover upstreams or missing fixtures")

    monkeypatch.setattr(Discovery, "check", forbidden)
    if os.name != "posix":
        # Windows lacks flock; the Linux CI exercises the real local worker below.
        monkeypatch.setattr(IsoWorker, "reconcile", lambda self: {"status": "completed"})
    monkeypatch.setattr(sys, "argv", daily_arguments(service))
    assert cli.main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == result["reconciliation"]["status"] == "completed"
    assert result["upstream_checked"] is False
    assert result["discovery"] == []
    assert "--busy-retries" in daily_arguments(service)
    assert "local publication" in service


@pytest.mark.parametrize("upstream_failure", [False, True])
def test_daily_fallback_checks_all_upstreams_before_retrying_local_contention(
    local_cli, monkeypatch, capsys, upstream_failure
):
    events, sleeps = [], []

    def check(self, release):
        events.append(("discovery", release))
        if upstream_failure and release == local_cli[0]:
            raise IntegrityError("untrusted upstream metadata")
        return {"release_id": release, "disposition": "unchanged"}

    answers = iter([DEFERRED, DEFERRED, {"status": "completed", "publications": []}])

    def reconcile(self):
        events.append(("reconcile", None))
        return next(answers)

    monkeypatch.setattr(Discovery, "check", check)
    monkeypatch.setattr(IsoWorker, "reconcile", reconcile)
    monkeypatch.setattr(cli.time, "sleep", sleeps.append)
    monkeypatch.setattr(sys, "argv", daily_arguments())
    assert cli.main() == (1 if upstream_failure else 0)
    result = json.loads(capsys.readouterr().out)
    assert events == [("discovery", release) for release in local_cli] + [("reconcile", None)] * 3
    assert len(local_cli) == 9
    assert sleeps == [30, 30]
    assert result["status"] == ("failed" if upstream_failure else "completed")
    assert result["upstream_checked"] is True
    assert result["reconciliation"]["status"] == "completed"
    assert result["reconciliation_attempts"] == 3
    assert len(result["discovery"]) == 9
    assert (
        sum(row["disposition"] == "check_failed" for row in result["discovery"]) == upstream_failure
    )


def test_daily_busy_retries_are_bounded_and_exhaustion_is_not_success(
    local_cli, monkeypatch, capsys
):
    checked, attempts, sleeps = [], [], []

    def check(self, release):
        checked.append(release)
        return {"release_id": release, "disposition": "unchanged"}

    def reconcile(self):
        attempts.append(1)
        return DEFERRED

    monkeypatch.setattr(Discovery, "check", check)
    monkeypatch.setattr(IsoWorker, "reconcile", reconcile)
    monkeypatch.setattr(cli.time, "sleep", sleeps.append)
    monkeypatch.setattr(sys, "argv", daily_arguments())
    assert cli.main() == 75
    result = json.loads(capsys.readouterr().out)
    assert checked == local_cli
    assert len(attempts) == result["reconciliation_attempts"] == 6
    assert sleeps == [30] * 5
    assert result["status"] == "deferred"
    assert result["reconciliation"] == DEFERRED
    assert "publications" not in result["reconciliation"]


def test_integrity_errors_are_not_treated_as_retryable_lock_contention(
    local_cli, monkeypatch, capsys
):
    calls = []

    def reconcile(self):
        calls.append(1)
        raise IntegrityError("corrupt local publication")

    def no_sleep(seconds):
        raise AssertionError("Integrity failures must not retry as busy")

    monkeypatch.setattr(IsoWorker, "reconcile", reconcile)
    monkeypatch.setattr(cli.time, "sleep", no_sleep)
    monkeypatch.setattr(sys, "argv", ["sudo-mirror", "iso", "reconcile", "--busy-retries", "5"])
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == 1
    assert calls == [1]
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "option,value",
    [
        ("--busy-retries", "-1"),
        ("--busy-retries", "11"),
        ("--busy-retry-seconds", "0"),
        ("--busy-retry-seconds", "61"),
    ],
)
def test_reconciliation_retry_parameters_have_finite_cli_bounds(monkeypatch, option, value):
    monkeypatch.setattr(sys, "argv", ["sudo-mirror", "iso", "reconcile", option, value])
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == 2


def test_hourly_discovery_still_honors_explicit_release_selection(local_cli, monkeypatch, capsys):
    checked = []

    def check(self, release):
        checked.append(release)
        return {"release_id": release, "disposition": "unchanged"}

    monkeypatch.setattr(Discovery, "check", check)
    monkeypatch.setattr(sys, "argv", ["sudo-mirror", "iso", "discover", "--release", local_cli[-1]])
    assert cli.main() == 0
    assert checked == [local_cli[-1]]
    assert len(json.loads(capsys.readouterr().out)) == 1
