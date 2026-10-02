"""Local administration commands."""

import argparse
from dataclasses import asdict
import json
import sqlite3

from .config import Settings
from .database import initialize
from .queue import Queue
from .status import build_status


def main() -> int:
    parser = argparse.ArgumentParser(prog="sudo-mirror")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init-db")
    commands.add_parser("status")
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
            result = {"initialized": True, "schema_version": 1}
        elif arguments.command == "status":
            result = build_status(settings)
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
    except (sqlite3.Error, RuntimeError, ValueError, OSError) as error:
        parser.exit(1, f"Operation failed ({type(error).__name__}); check local configuration and database state.\n")


if __name__ == "__main__":
    raise SystemExit(main())
