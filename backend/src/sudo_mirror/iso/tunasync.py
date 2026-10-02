"""A one-attempt control adapter for the actual tunasync worker protocol."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import subprocess
import sys
from threading import Event, Thread
import time
from urllib.error import URLError
from urllib.request import Request, urlopen
from uuid import uuid4

from .config import IsoSettings
from .sources import approved_url


class TransferError(RuntimeError):
    pass


def transfer_command(settings: IsoSettings, candidate: dict) -> list[str]:
    approved_url(candidate["source_url"], fixture=settings.fixture)
    filename = candidate["filename"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+\.iso", filename) or filename.startswith("."):
        raise TransferError("Unsafe ISO filename")
    return [
        settings.curl_binary,
        "--fail",
        "--silent",
        "--show-error",
        "--retry",
        "0",
        "--proto",
        "=http" if settings.fixture else "=https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "30",
        "--max-time",
        str(settings.timeout_seconds),
        "--max-filesize",
        str(candidate["declared_bytes"]),
        "--output",
        filename,
        "--url",
        candidate["source_url"],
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
command = {quote(shlex.join(transfer_command(settings, candidate)))}
retry = 1
interval = 525600
timeout = {settings.timeout_seconds}
"""


class TunasyncExecutor:
    def __init__(self, settings: IsoSettings):
        self.settings = settings

    def transfer(
        self, candidate: dict, directory: Path, *, heartbeat, lock_descriptors: tuple[int, ...]
    ) -> dict:
        if os.name != "posix":
            raise TransferError("The pinned tunasync executor requires Linux")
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
                return {"engine": "tunasync-v0.10.0/curl", "statuses": statuses, "attempts": 1}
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
