"""A one-attempt control adapter for the actual tunasync worker protocol."""

import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import time
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from urllib.error import URLError
from urllib.request import Request, urlopen
from uuid import uuid4

from .config import IsoSettings
from .transfer import NETWORK_FAILURES, build_plan


class TransferError(RuntimeError):
    pass


def transfer_command(settings: IsoSettings, candidate: dict, *, directory: Path) -> list[str]:
    build_plan(settings, candidate)
    return [
        sys.executable,
        "-m",
        "sudo_mirror.iso.transfer",
        "--plan",
        str(directory / "transfer-plan.json"),
    ]


def worker_config(
    settings: IsoSettings,
    candidate: dict,
    *,
    directory: Path,
    manager_url: str,
    worker_port: int,
    worker_name: str,
    mirror_name: str,
) -> str:
    quote = json.dumps
    return f"""[global]
name = {quote(worker_name)}
log_dir = {quote(str(directory / "logs"))}
mirror_dir = {quote(str(directory / "content"))}
concurrent = 1
interval = 525600
retry = 1
timeout = {settings.timeout_seconds}

[manager]
api_base = {quote(manager_url)}

[server]
hostname = "127.0.0.1"
listen_addr = "127.0.0.1"
listen_port = {worker_port}

[cgroup]
enable = false

[[mirrors]]
name = {quote(mirror_name)}
provider = "command"
upstream = {quote(candidate["source_url"])}
mirror_dir = {quote(str(directory / "content"))}
log_dir = {quote(str(directory / "logs"))}
command = {quote(shlex.join(transfer_command(settings, candidate, directory=directory)))}
retry = 1
interval = 525600
timeout = {settings.timeout_seconds}
"""


def transfer_result(path: Path, plan) -> dict:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
            raise ValueError()
        result = json.loads(path.read_text(encoding="utf-8"))
        if (
            not isinstance(result, dict)
            or set(result) != {"method", "fallback_reason", "rsync_exit_code", "bytes"}
            or not isinstance(result["method"], str)
            or result["method"] not in {"rsync", "https"}
            or type(result["bytes"]) is not int
            or result["bytes"] != plan.declared_bytes
            or result["fallback_reason"] not in (None, "rsync_network_failure")
            or result["rsync_exit_code"] is not None
            and (
                type(result["rsync_exit_code"]) is not int
                or result["rsync_exit_code"] not in NETWORK_FAILURES
            )
            or result["fallback_reason"] is None
            and result["rsync_exit_code"] is not None
            or result["fallback_reason"] is not None
            and (result["method"] != "https" or result["rsync_exit_code"] is None)
            or result["method"] == "rsync"
            and plan.rsync_url is None
            or result["method"] == "https"
            and plan.rsync_url is not None
            and result["fallback_reason"] is None
            or result["fallback_reason"] is not None
            and plan.rsync_url is None
        ):
            raise ValueError()
    except (OSError, ValueError, TypeError):
        raise TransferError("The transfer result does not match its approved plan") from None
    return result


class TunasyncExecutor:
    def __init__(self, settings: IsoSettings):
        self.settings = settings

    def transfer(
        self, candidate: dict, directory: Path, *, heartbeat, lock_descriptors: tuple[int, ...]
    ) -> dict:
        if os.name != "posix":
            raise TransferError("The pinned tunasync executor requires Linux")
        plan = build_plan(self.settings, candidate)
        plan_path = directory / "transfer-plan.json"
        with plan_path.open("x", encoding="utf-8") as target:
            json.dump(asdict(plan), target)
        os.chmod(plan_path, 0o600)
        version = subprocess.run(
            [self.settings.tunasync_binary, "--version"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        if version.returncode or not re.search(rb"Version:\s*v?0\.10\.0(?:\s|$)", version.stdout):
            raise TransferError("The required tunasync v0.10.0 binary is unavailable")
        worker_name, mirror_name, nonce = "sudo-" + uuid4().hex, "iso", uuid4().hex
        terminal, initialized = Event(), Event()
        statuses = []
        manager_prefix = "/" + nonce

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, data, code=200):
                body = json.dumps(data).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == f"{manager_prefix}/workers/{worker_name}/jobs":
                    self.reply([{"name": mirror_name, "status": "paused"}])
                else:
                    self.reply({}, 404)

            def do_POST(self):
                if not self.path.startswith(manager_prefix + "/"):
                    self.reply({}, 404)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 <= length <= 65536:
                        raise ValueError()
                    payload = json.loads(self.rfile.read(length))
                except (ValueError, json.JSONDecodeError):
                    self.reply({}, 400)
                    return
                if self.path.endswith(f"/jobs/{mirror_name}"):
                    state = payload.get("status")
                    statuses.append(state)
                    self.reply({})
                    if state in ("success", "failed"):
                        terminal.set()
                else:
                    self.reply({})
                    if self.path.endswith("/schedules"):
                        initialized.set()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            worker_port = reservation.getsockname()[1]
        config = directory / "worker.toml"
        try:
            config.write_text(
                worker_config(
                    self.settings,
                    candidate,
                    directory=directory,
                    manager_url=f"http://127.0.0.1:{server.server_port}{manager_prefix}",
                    worker_port=worker_port,
                    worker_name=worker_name,
                    mirror_name=mirror_name,
                ),
                encoding="utf-8",
            )
            os.chmod(config, 0o600)
        except Exception:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            raise
        process = None
        read_pipe = write_pipe = None
        started = time.monotonic()
        next_heartbeat = started
        control_url = f"http://127.0.0.1:{worker_port}/"

        def command(verb):
            request = Request(
                control_url,
                data=json.dumps({"cmd": verb, "mirror_id": mirror_name, "options": {}}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(request, timeout=5) as response:
                if response.status != 200:
                    raise TransferError("The tunasync control command was rejected")

        try:
            (directory / "content").mkdir(mode=0o700, exist_ok=True)
            with (directory / "tunasync.log").open("wb") as output:
                read_pipe, write_pipe = os.pipe()
                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "sudo_mirror.iso.watchdog",
                        str(read_pipe),
                        self.settings.tunasync_binary,
                        "worker",
                        "--config",
                        str(config),
                    ],
                    pass_fds=(read_pipe, *lock_descriptors),
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                os.close(read_pipe)
                read_pipe = None
                sent = False
                while not terminal.wait(0.2):
                    current = time.monotonic()
                    if process.poll() is not None:
                        raise TransferError("Tunasync exited without a confirmed terminal result")
                    if current - started > self.settings.timeout_seconds + 30:
                        raise TransferError("The bounded tunasync attempt timed out")
                    if current >= next_heartbeat:
                        heartbeat()
                        next_heartbeat = current + self.settings.heartbeat_seconds
                    if initialized.is_set() and not sent:
                        try:
                            command("start")
                            sent = True
                        except URLError:
                            if current - started > 20:
                                raise TransferError(
                                    "Tunasync did not expose its loopback control endpoint"
                                ) from None
                heartbeat()
                if (
                    not sent
                    or statuses.count("syncing") != 1
                    or statuses.count("success") != 1
                    or "failed" in statuses
                ):
                    raise TransferError(
                        "Tunasync did not report exactly one successful transfer attempt"
                    )
                command("disable")
                result = transfer_result(directory / "transfer-result.json", plan)
                engine = (
                    "rsync"
                    if result["method"] == "rsync"
                    else "https-fallback"
                    if result["fallback_reason"]
                    else "curl"
                )
                return {
                    "engine": "tunasync-v0.10.0/" + engine,
                    "statuses": statuses,
                    "attempts": 1,
                    **result,
                }
        finally:
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=10)
            if write_pipe is not None:
                os.close(write_pipe)
            if read_pipe is not None:
                os.close(read_pipe)
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
