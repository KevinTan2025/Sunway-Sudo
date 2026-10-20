"""Command line for the collector, observation windows, maintenance and exports."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import sys
from threading import Event
import time

from . import VERSION, config, export, page
from .collector import Collector
from .notify import Notifier
from .probe import Requester
from .store import Store, StoreError

DEFAULT_DB = Path("/var/lib/sudo-status/status.sqlite3")
DEFAULT_PUBLIC = Path("/var/lib/sudo-status/public")


def moment(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError("use an ISO 8601 time with an offset") from None
    if parsed.tzinfo is None:
        raise argparse.ArgumentTypeError("the time must include Z or an offset")
    stamp = parsed.timestamp()
    if stamp % config.SLOT_SECONDS:
        raise argparse.ArgumentTypeError("the time must be a whole UTC minute")
    return int(stamp)


def day(value):
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        raise argparse.ArgumentTypeError("use YYYY-MM-DD") from None
    return int(parsed.timestamp())


def acquire_lock(path):
    import fcntl

    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "a")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    return handle


def run(arguments):
    lock = acquire_lock(arguments.lock)
    if lock is None:
        print("Another status collector holds the lock.", file=sys.stderr)
        return 3
    store = Store(arguments.db)
    notifier = Notifier(
        os.environ.get("SUDO_STATUS_NOTIFY_URL"),
        os.environ.get("SUDO_STATUS_NOTIFY_TOKEN"),
        os.environ.get("SUDO_STATUS_HEARTBEAT_URL"),
    )
    reported = 0

    def after_slot(slot, samples):
        nonlocal reported
        notifier.observe(slot, samples)
        if notifier.failed_deliveries != reported:
            reported = notifier.failed_deliveries
            store.add_event(
                int(time.time()), "notification_failed", str(reported), collector.run_id
            )
        page.render(store, arguments.public, time.time())

    collector = Collector(store, Requester(), after_slot=after_slot)
    stop = Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())
    notifier.started(VERSION)
    page.render(store, arguments.public, time.time())
    collector.run(stop)
    store.close()
    return 0


def add_window(arguments):
    store = Store(arguments.db)
    end = arguments.start + int(arguments.days * 86400)
    store.add_window(arguments.name, arguments.start, end, config.protocol_hash(), int(time.time()))
    print(f"Registered {arguments.name}: {export.utc(arguments.start)} to {export.utc(end)}.")
    return 0


def list_windows(arguments):
    for item in Store(arguments.db).windows():
        print(
            f"{item['name']}\t{export.utc(item['start_slot'])}\t{export.utc(item['end_slot'])}\t"
            f"{item['protocol_hash'][:12]}"
        )
    return 0


def add_maintenance(arguments):
    identifier = Store(arguments.db).add_maintenance(
        arguments.start, arguments.end, arguments.scope, arguments.reason, int(time.time())
    )
    print(f"Registered maintenance {identifier}.")
    return 0


def list_maintenance(arguments):
    for item in Store(arguments.db).maintenance():
        print(
            f"{item['id']}\t{export.utc(item['start_slot'])}\t{export.utc(item['end_slot'])}\t"
            f"{item['scope']}\t{item['reason']}"
        )
    return 0


def run_export(arguments):
    store = Store(arguments.db)
    now = time.time()
    if arguments.window:
        window = store.window(arguments.window)
        start, end, name = window["start_slot"], window["end_slot"], window["name"]
        protocol = window["protocol_hash"]
        out = arguments.out
    else:
        start = arguments.day if arguments.day is not None else int(now // 86400) * 86400 - 86400
        end, protocol = start + 86400, None
        name = "day-" + datetime.fromtimestamp(start, timezone.utc).strftime("%Y-%m-%d")
        out = arguments.out / name
    summary = export.export(
        store, out, start=start, end=end, now=now, name=name, protocol_hash=protocol
    )
    print(json.dumps({"name": name, "complete": summary["window"]["complete"], "out": str(out)}))
    return 0


def render_page(arguments):
    page.render(Store(arguments.db), arguments.public, time.time())
    return 0


def show_protocol(_):
    print(json.dumps({"hash": config.protocol_hash(), "protocol": config.protocol()}, indent=2))
    return 0


def parser():
    root = argparse.ArgumentParser(prog="sudo_status")
    root.add_argument("--db", type=Path, default=DEFAULT_DB)
    commands = root.add_subparsers(dest="command", required=True)

    command = commands.add_parser("run", help="Run the 60-second collector")
    command.add_argument("--public", type=Path, default=DEFAULT_PUBLIC)
    command.add_argument("--lock", type=Path, default=Path("/run/sudo-status/collector.lock"))
    command.set_defaults(handler=run)

    windows = commands.add_parser("window").add_subparsers(dest="action", required=True)
    command = windows.add_parser("add", help="Register a future observation window")
    command.add_argument("name")
    command.add_argument("--start", type=moment, required=True)
    command.add_argument("--days", type=float, required=True)
    command.set_defaults(handler=add_window)
    windows.add_parser("list").set_defaults(handler=list_windows)

    maintenance = commands.add_parser("maintenance").add_subparsers(dest="action", required=True)
    command = maintenance.add_parser("add", help="Register planned maintenance before it starts")
    command.add_argument("--start", type=moment, required=True)
    command.add_argument("--end", type=moment, required=True)
    command.add_argument("--scope", default="all")
    command.add_argument("--reason", required=True)
    command.set_defaults(handler=add_maintenance)
    maintenance.add_parser("list").set_defaults(handler=list_maintenance)

    command = commands.add_parser("export", help="Export a window or one UTC day")
    choice = command.add_mutually_exclusive_group(required=True)
    choice.add_argument("--window")
    choice.add_argument("--day", type=day)
    choice.add_argument("--previous-day", action="store_true")
    command.add_argument("--out", type=Path, required=True)
    command.set_defaults(handler=run_export)

    command = commands.add_parser("page", help="Render the public page once")
    command.add_argument("--public", type=Path, default=DEFAULT_PUBLIC)
    command.set_defaults(handler=render_page)

    commands.add_parser("protocol", help="Print the frozen protocol").set_defaults(
        handler=show_protocol
    )
    return root


def main(argv=None):
    arguments = parser().parse_args(argv)
    try:
        return arguments.handler(arguments)
    except StoreError as error:
        print(f"Refused: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
