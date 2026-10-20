from status_support import START

import argparse
import json
import sys

import pytest
from sudo_status import cli, config
from sudo_status.notify import Notifier
from sudo_status.store import Store


def sample(series, outcome, reason="fixture"):
    return {"series": series, "outcome": outcome, "reason": reason}


def test_alerts_fire_after_consecutive_failures_and_recover_after_successes():
    sent = []
    notifier = Notifier("https://ntfy.example/sudo-topic", deliver=lambda *args: sent.append(args))
    slot = START
    for outcome in ("failure", "failure", "missing", "failure", "failure", "success", "success"):
        notifier.observe(slot, [sample("apt-v6", outcome, "connection_refused")])
        slot += 60
    notifier.wait()
    texts = [text for _, text, _ in sent]
    assert texts == [
        "DOWN apt-v6: 3 consecutive failures, latest 2026-11-01 16:03 UTC (connection_refused)",
        "RECOVERED apt-v6 at 2026-11-01 16:06 UTC",
    ]


def test_delivery_problems_are_counted_and_never_raise():
    def fail(*_):
        raise OSError("offline")

    beats = []
    notifier = Notifier(
        "https://ntfy.example/topic",
        heartbeat_url="https://hc.example/ping",
        deliver=fail,
        beat=beats.append,
    )
    notifier.started("1.0.0")
    notifier.observe(START, [sample("iso-v4", "success")])
    notifier.wait()
    assert notifier.failed_deliveries == 1
    assert beats == ["https://hc.example/ping"]


@pytest.mark.parametrize(
    "url", ["http://ntfy.example/topic", "https://user:secret@ntfy.example/topic", "ftp://x"]
)
def test_notification_urls_must_be_plain_https(url):
    with pytest.raises(ValueError):
        Notifier(url)
    assert Notifier(None).url is None


def test_times_must_be_explicit_whole_utc_minutes():
    assert cli.moment("2026-11-02T00:00:00+08:00") == START
    assert cli.moment("2026-11-01T16:00:00Z") == START
    for value in ("2026-11-01T16:00:30Z", "2026-11-01T16:00:00", "yesterday"):
        with pytest.raises(argparse.ArgumentTypeError):
            cli.moment(value)


def test_cli_registers_windows_and_maintenance_and_exports_days(tmp_path, capsys, monkeypatch):
    db = tmp_path / "status.sqlite3"
    monkeypatch.setattr(cli.time, "time", lambda: START - 3600)
    assert (
        cli.main(
            [
                "--db",
                str(db),
                "window",
                "add",
                "shakedown",
                "--start",
                "2026-11-01T16:00:00Z",
                "--days",
                "7",
            ]
        )
        == 0
    )
    assert "2026-11-08T16:00:00Z" in capsys.readouterr().out
    assert (
        cli.main(
            [
                "--db",
                str(db),
                "window",
                "add",
                "shakedown",
                "--start",
                "2026-11-01T16:00:00Z",
                "--days",
                "7",
            ]
        )
        == 2
    )
    assert "window_already_registered" in capsys.readouterr().err
    assert (
        cli.main(
            [
                "--db",
                str(db),
                "maintenance",
                "add",
                "--start",
                "2026-11-01T17:00:00Z",
                "--end",
                "2026-11-01T17:10:00Z",
                "--scope",
                "readyz",
                "--reason",
                "Controlled Nginx stop",
            ]
        )
        == 0
    )
    assert cli.main(["--db", str(db), "maintenance", "list"]) == 0
    assert "Controlled Nginx stop" in capsys.readouterr().out
    monkeypatch.setattr(cli.time, "time", lambda: START + 2 * 86400)
    assert (
        cli.main(["--db", str(db), "export", "--previous-day", "--out", str(tmp_path / "exports")])
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result == {
        "name": "day-2026-11-02",
        "complete": True,
        "out": str(tmp_path / "exports" / "day-2026-11-02"),
    }
    assert (
        cli.main(["--db", str(db), "export", "--window", "shakedown", "--out", str(tmp_path / "w")])
        == 0
    )
    capsys.readouterr()
    summary = json.loads((tmp_path / "w/summary.json").read_text())
    assert summary["window"]["settled_slots_per_series"] == 2880
    assert summary["protocol_hash"] == Store(db).window("shakedown")["protocol_hash"]
    assert cli.main(["--db", str(db), "protocol"]) == 0
    assert json.loads(capsys.readouterr().out)["hash"] == config.protocol_hash()


@pytest.mark.skipif(sys.platform != "linux", reason="flock is Linux-only")
def test_only_one_collector_can_hold_the_lock(tmp_path):
    first = cli.acquire_lock(tmp_path / "run/collector.lock")
    assert first is not None
    assert cli.acquire_lock(tmp_path / "run/collector.lock") is None
    first.close()
    assert cli.acquire_lock(tmp_path / "run/collector.lock") is not None
