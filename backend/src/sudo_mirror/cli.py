"""Local administration commands."""

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from urllib.parse import urlsplit

from .config import Settings
from .alerts import AlertStore
from .database import SCHEMA_VERSION, connect, initialize
from .monitor import Monitor, StorageThresholds
from .queue import Queue
from .status import build_status


def discover_iso(db_path, iso, releases=()):
    from .iso.discovery import Discovery

    with connect(db_path, readonly=True) as connection:
        selected = releases or [
            row[0] for row in connection.execute("SELECT id FROM releases ORDER BY id")
        ]
    detector = Discovery(db_path, iso)
    result = []
    for release in selected:
        try:
            result.append(detector.check(release))
        except Exception as error:
            result.append(
                {
                    "release_id": release,
                    "disposition": "check_failed",
                    "reason": type(error).__name__,
                }
            )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(prog="sudo-mirror")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init-db")
    commands.add_parser("status")
    collect_parser = commands.add_parser("collect")
    collect_commands = collect_parser.add_subparsers(dest="collect_command", required=True)
    package_parser = collect_commands.add_parser("packages")
    package_parser.add_argument("--local-origin", default="http://127.0.0.1:8081")
    package_parser.add_argument(
        "--ubuntu-keyring",
        type=Path,
        default=Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg"),
    )
    package_parser.add_argument(
        "--debian-keyring",
        type=Path,
        default=Path("/usr/share/keyrings/debian-archive-keyring.gpg"),
    )
    metrics_parser = collect_commands.add_parser("metrics")
    metrics_parser.add_argument("--nginx-log", type=Path, action="append", default=[])
    metrics_parser.add_argument("--acng-log", type=Path, action="append", default=[])
    metrics_parser.add_argument("--window-seconds", type=int, default=86400)
    metrics_parser.add_argument(
        "--rollup",
        action="store_true",
        help="Persist managed apt.log, iso.log and cache log cursors with UTC daily totals",
    )
    metrics_parser.add_argument(
        "--textfile",
        type=Path,
        help="After a rollup, replace this node exporter .prom file with cumulative totals",
    )
    alert_parser = commands.add_parser("alerts")
    alert_commands = alert_parser.add_subparsers(dest="alert_command", required=True)
    alert_list = alert_commands.add_parser("list")
    alert_list.add_argument(
        "--state", choices=("all", "open", "acknowledged", "resolved"), default="all"
    )
    alert_ack = alert_commands.add_parser("acknowledge")
    alert_ack.add_argument("id", type=int)
    alert_ack.add_argument("--actor", required=True)
    monitor_parser = commands.add_parser("monitor")
    monitor_commands = monitor_parser.add_subparsers(dest="monitor_command", required=True)
    monitor_once = monitor_commands.add_parser("once")
    monitor_once.add_argument("--service", action="append", default=[])
    monitor_once.add_argument(
        "--tls-certificate",
        action="store_true",
        help="Check the configured HTTPS name on fixed loopback port 443",
    )
    monitor_once.add_argument("--tls-warning-days", type=int, default=14)
    monitor_once.add_argument("--disk-path", type=Path)
    monitor_once.add_argument("--disk-require-mount", action="store_true", default=None)
    monitor_once.add_argument("--apt-disk-require-mount", action="store_true", default=None)
    monitor_once.add_argument("--disk-min-free-bytes", type=int, default=2 * 1024**3)
    monitor_once.add_argument("--disk-min-free-ratio", type=float, default=0.10)
    for prefix in ("system", "apt"):
        monitor_once.add_argument(f"--{prefix}-disk-path", type=Path)
        monitor_once.add_argument(f"--{prefix}-disk-min-free-bytes", type=int, default=2 * 1024**3)
        monitor_once.add_argument(f"--{prefix}-disk-min-free-ratio", type=float, default=0.10)
    queue_parser = commands.add_parser("queue")
    queue_commands = queue_parser.add_subparsers(dest="queue_command", required=True)
    enqueue = queue_commands.add_parser("enqueue")
    enqueue.add_argument("--release", required=True)
    enqueue.add_argument("--fingerprint", required=True)
    enqueue.add_argument("--provenance", required=True, choices=("fixture", "upstream"))
    queue_commands.add_parser("list")
    queue_commands.add_parser("recover")
    retry = queue_commands.add_parser("retry")
    retry.add_argument("id", type=int)
    iso_parser = commands.add_parser("iso")
    iso_parser.add_argument(
        "--config",
        type=Path,
        default=Path(os.environ.get("SUDO_ISO_CONFIG", "/etc/sudo-mirror/iso.toml")),
    )
    iso_commands = iso_parser.add_subparsers(dest="iso_command", required=True)
    discover = iso_commands.add_parser("discover")
    discover.add_argument("--release", action="append", default=[])
    iso_commands.add_parser("worker-once")
    reconcile = iso_commands.add_parser("reconcile")
    reconcile.add_argument(
        "--check-upstream",
        action="store_true",
        help="Check every upstream release before attempting local reconciliation",
    )
    reconcile.add_argument("--busy-retries", type=int, choices=range(0, 11), default=0)
    reconcile.add_argument("--busy-retry-seconds", type=int, choices=range(1, 61), default=30)
    arguments = parser.parse_args()
    try:
        settings = Settings.from_env()
        if arguments.command == "init-db":
            initialize(settings.db_path)
            result = {"initialized": True, "schema_version": SCHEMA_VERSION}
        elif arguments.command == "status":
            result = build_status(settings)
        elif arguments.command == "collect":
            from .observations import save_metrics, save_packages

            if arguments.collect_command == "packages":
                from .packages import PackageSettings, collect_packages

                stamp = time.time()
                result = collect_packages(
                    PackageSettings(
                        local_origin=arguments.local_origin,
                        public_base_url=settings.public_base_url,
                        keyrings={
                            "ubuntu": arguments.ubuntu_keyring,
                            "debian": arguments.debian_keyring,
                        },
                    ),
                    now=stamp,
                )
                save_packages(settings.db_path, result, observed_at=stamp)
            else:
                from .metrics import MetricsSettings, collect_metrics

                result = collect_metrics(
                    MetricsSettings(
                        nginx_logs=tuple(arguments.nginx_log),
                        acng_logs=tuple(arguments.acng_log),
                        window_seconds=arguments.window_seconds,
                    )
                )
                if arguments.rollup:
                    from .rollups import save_with_rollups
                    from .network import collect as collect_network

                    logs = {path.name: path for path in arguments.nginx_log}
                    if (
                        len(arguments.nginx_log) != 2
                        or set(logs) != {"apt.log", "iso.log"}
                        or len(arguments.acng_log) != 1
                    ):
                        raise ValueError(
                            "Rollups require exactly apt.log, iso.log and one ACNG log"
                        )
                    save_with_rollups(
                        settings.db_path,
                        result,
                        {
                            "nginx-apt": logs["apt.log"],
                            "nginx-iso": logs["iso.log"],
                            "acng": arguments.acng_log[0],
                        },
                        network_sample=collect_network(settings.network_interfaces),
                    )
                    if arguments.textfile:
                        from .textfile import write as write_textfile

                        # Committed rollups stand; a missing exporter directory
                        # only leaves the live charts stale.
                        try:
                            write_textfile(settings.db_path, arguments.textfile)
                        except (sqlite3.Error, ValueError, OSError) as error:
                            print(
                                f"Textfile export skipped ({type(error).__name__}).",
                                file=sys.stderr,
                            )
                else:
                    if arguments.textfile:
                        raise ValueError("Textfile export requires --rollup")
                    save_metrics(settings.db_path, result)
        elif arguments.command == "alerts":
            alerts = AlertStore(settings.db_path)
            if arguments.alert_command == "list":
                result = alerts.public_list(state=arguments.state)
            else:
                result = {"alert": alerts.acknowledge(arguments.id, actor=arguments.actor)}
        elif arguments.command == "monitor":
            tls_hostname = None
            if arguments.tls_certificate:
                origin = urlsplit(settings.public_base_url or "")
                if (
                    origin.scheme != "https"
                    or not origin.hostname
                    or origin.port not in (None, 443)
                ):
                    raise ValueError(
                        "TLS monitoring requires the configured HTTPS origin on port 443"
                    )
                tls_hostname = origin.hostname
            result = Monitor(settings.db_path).collect_once(
                services=tuple(arguments.service),
                disk_path=arguments.disk_path,
                thresholds=StorageThresholds(
                    arguments.disk_min_free_bytes, arguments.disk_min_free_ratio
                ),
                system_disk_path=arguments.system_disk_path,
                apt_disk_path=arguments.apt_disk_path,
                system_thresholds=StorageThresholds(
                    arguments.system_disk_min_free_bytes, arguments.system_disk_min_free_ratio
                ),
                apt_thresholds=StorageThresholds(
                    arguments.apt_disk_min_free_bytes, arguments.apt_disk_min_free_ratio
                ),
                disk_require_mount=settings.iso_storage_required
                if arguments.disk_require_mount is None
                else arguments.disk_require_mount,
                apt_disk_require_mount=settings.apt_storage_required
                if arguments.apt_disk_require_mount is None
                else arguments.apt_disk_require_mount,
                tls_hostname=tls_hostname,
                tls_warning_days=arguments.tls_warning_days,
                observe_schedules=True,
            )
        elif arguments.command == "iso":
            from .iso.config import IsoSettings
            from .iso.worker import IsoWorker

            iso = IsoSettings.load(arguments.config)
            if settings.public_base_url != iso.public_base_url:
                raise ValueError("ISO public origin must match the API public origin")
            if arguments.iso_command == "discover":
                result = discover_iso(settings.db_path, iso, arguments.release)
            elif arguments.iso_command == "worker-once":
                result = IsoWorker(settings.db_path, iso).once()
            else:
                # Upstream checks must still run when a transfer holds the local lock.
                discovery = discover_iso(settings.db_path, iso) if arguments.check_upstream else []
                worker = IsoWorker(settings.db_path, iso)
                for attempt in range(arguments.busy_retries + 1):
                    reconciliation = worker.reconcile()
                    if reconciliation["status"] != "deferred" or attempt == arguments.busy_retries:
                        break
                    time.sleep(arguments.busy_retry_seconds)
                result = {
                    "status": "failed"
                    if any(row.get("disposition") == "check_failed" for row in discovery)
                    else reconciliation["status"],
                    "reconciliation": reconciliation,
                    "reconciliation_attempts": attempt + 1,
                    "upstream_checked": arguments.check_upstream,
                    "discovery": discovery,
                }
        else:
            queue = Queue(settings.db_path)
            if arguments.queue_command == "enqueue":
                result = asdict(
                    queue.enqueue(
                        arguments.release, arguments.fingerprint, provenance=arguments.provenance
                    )
                )
            elif arguments.queue_command == "recover":
                result = {"recovered": queue.recover_expired()}
            elif arguments.queue_command == "retry":
                result = {"job_id": queue.retry(arguments.id), "disposition": "manually_requeued"}
            else:
                result = queue.list_jobs()
        print(json.dumps(result, indent=2))
        if (
            arguments.command == "iso"
            and isinstance(result, dict)
            and result.get("status") == "deferred"
        ):
            return 75
        if arguments.command == "iso" and (
            (isinstance(result, dict) and result.get("status") == "failed")
            or (
                isinstance(result, list)
                and any(row.get("disposition") == "check_failed" for row in result)
            )
        ):
            return 1
        return 0
    except (sqlite3.Error, RuntimeError, ValueError, LookupError, OSError) as error:
        parser.exit(
            1,
            f"Operation failed ({type(error).__name__}); check local configuration and database state.\n",
        )


if __name__ == "__main__":
    raise SystemExit(main())
