"""Local administration commands."""

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sqlite3

from .config import Settings
from .alerts import AlertStore
from .database import SCHEMA_VERSION, initialize
from .monitor import Monitor, StorageThresholds
from .queue import Queue
from .status import build_status


def main() -> int:
    parser = argparse.ArgumentParser(prog="sudo-mirror")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init-db")
    commands.add_parser("status")
    alert_parser = commands.add_parser("alerts")
    alert_commands = alert_parser.add_subparsers(dest="alert_command", required=True)
    alert_list = alert_commands.add_parser("list")
    alert_list.add_argument("--state", choices=("all", "open", "acknowledged", "resolved"), default="all")
    alert_ack = alert_commands.add_parser("acknowledge")
    alert_ack.add_argument("id", type=int)
    alert_ack.add_argument("--actor", required=True)
    monitor_parser = commands.add_parser("monitor")
    monitor_commands = monitor_parser.add_subparsers(dest="monitor_command", required=True)
    monitor_once = monitor_commands.add_parser("once")
    monitor_once.add_argument("--service", action="append", default=[])
    monitor_once.add_argument("--disk-path", type=Path)
    monitor_once.add_argument("--disk-min-free-bytes", type=int, default=2 * 1024 ** 3)
    monitor_once.add_argument("--disk-min-free-ratio", type=float, default=0.10)
    queue_parser = commands.add_parser("queue")
    queue_commands = queue_parser.add_subparsers(dest="queue_command", required=True)
    enqueue = queue_commands.add_parser("enqueue")
    enqueue.add_argument("--release", required=True)
    enqueue.add_argument("--fingerprint", required=True)
    enqueue.add_argument("--provenance", required=True, choices=("fixture", "upstream"))
    queue_commands.add_parser("list")
    queue_commands.add_parser("recover")
    arguments = parser.parse_args()
    try:
        settings = Settings.from_env()
        if arguments.command == "init-db":
            initialize(settings.db_path)
            result = {"initialized": True, "schema_version": SCHEMA_VERSION}
        elif arguments.command == "status":
            result = build_status(settings)
        elif arguments.command == "alerts":
            alerts = AlertStore(settings.db_path)
            if arguments.alert_command == "list":
                result = alerts.public_list(state=arguments.state)
            else:
                result = {"alert": alerts.acknowledge(arguments.id, actor=arguments.actor)}
        elif arguments.command == "monitor":
            result = Monitor(settings.db_path).collect_once(
                services=tuple(arguments.service), disk_path=arguments.disk_path,
                thresholds=StorageThresholds(arguments.disk_min_free_bytes, arguments.disk_min_free_ratio),
            )
        else:
            queue = Queue(settings.db_path)
            if arguments.queue_command == "enqueue":
                result = asdict(queue.enqueue(arguments.release, arguments.fingerprint,
                                              provenance=arguments.provenance))
            elif arguments.queue_command == "recover":
                result = {"recovered": queue.recover_expired()}
            else:
                result = queue.list_jobs()
        print(json.dumps(result, indent=2))
        return 0
    except (sqlite3.Error, RuntimeError, ValueError, LookupError, OSError) as error:
        parser.exit(1, f"Operation failed ({type(error).__name__}); check local configuration and database state.\n")


if __name__ == "__main__":
    raise SystemExit(main())
