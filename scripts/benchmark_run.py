"""Measure one cache experiment run and record it for the public benchmarks history.

Each invocation writes exactly one JSON file in the schema that
backend/src/sudo_mirror/benchmarks.py reads, including failed and interrupted
runs. Only the standard library is used, so it runs on any measuring client.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit

USER_AGENT = "SUDO-benchmark/1 (+https://sudo.kevin.moe)"
FAMILIES = {"ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}
CLIENT = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
PATH = re.compile(r"/[A-Za-z0-9._~+/-]{1,400}")
EPILOG = """
procedure:
  Use one object for every condition, for example a .deb from the Packages
  index, with its exact size and SHA-256. Pick one of several megabytes: for
  a small object the time is mostly connection setup, not transfer.
  Fetch it over HTTPS from an upstream
  mirror that serves the same path (direct), from sudo.kevin.moe right after
  an operator removed that object from the Apt-Cacher NG cache (cold), and
  from sudo.kevin.moe again while it is cached (warm). Record at least five
  runs per condition at different times of day, from the same client and
  address family. Take --commit from https://sudo.kevin.moe/api/v1/version.

  For the network baseline, run "iperf3 -s -1" on the far end for one test;
  the client runs in reverse mode so the far end sends, as a download does.

  Copy every result, including failed and interrupted runs, into
  /var/lib/sudo-mirror/benchmarks/ on the mirror, readable by sudo-app.
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve(host: str, family: str, port: int) -> str:
    entries = socket.getaddrinfo(host, port, FAMILIES[family], socket.SOCK_STREAM)
    return entries[0][4][0]


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to one resolved address while verifying the certificate for the host."""

    def __init__(self, host, address, port, *, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        sock = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def run_document(kind, condition, client, family, started_at, commit, item):
    return {
        "schema": 1,
        "kind": kind,
        "condition": condition,
        "client": client,
        "family": family,
        "started_at": started_at,
        "status": "failed",
        "commit": commit,
        "object": item,
        "ttfb_seconds": None,
        "total_seconds": None,
        "bytes": None,
        "throughput_bits_per_second": None,
    }


def measure_http(arguments, *, connect=PinnedHTTPSConnection, lookup=resolve, clock=time.monotonic):
    """Download the object once; returns the run and a reason for any failure."""
    url = urlsplit(arguments.url)
    port = url.port or 443
    run = run_document(
        "http",
        arguments.condition,
        arguments.client,
        arguments.family,
        utc_now(),
        arguments.commit,
        {"path": url.path, "bytes": arguments.bytes, "sha256": arguments.sha256},
    )
    started = clock()
    deadline = started + arguments.timeout
    digest, received, reason = hashlib.sha256(), 0, None
    connection = None
    try:
        address = lookup(url.hostname, arguments.family, port)
        connection = connect(url.hostname, address, port, timeout=arguments.timeout)
        connection.request(
            "GET",
            url.path,
            headers={
                "Accept-Encoding": "identity",
                "User-Agent": USER_AGENT,
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        run["ttfb_seconds"] = round(clock() - started, 6)
        if response.status != 200:
            # Redirects are not followed: the object must come from this origin.
            reason = f"http_{response.status}"
        else:
            while True:
                remaining = deadline - clock()
                if remaining <= 0:
                    raise TimeoutError("Download exceeded its time budget")
                if connection.sock is not None:
                    connection.sock.settimeout(remaining)
                chunk = response.read1(65536)
                if not chunk:
                    break
                digest.update(chunk)
                received += len(chunk)
                if received > arguments.bytes:
                    reason = "size_exceeded"
                    break
            run["bytes"] = received
            if reason is None and received != arguments.bytes:
                reason = "size_mismatch"
            elif reason is None and digest.hexdigest() != arguments.sha256:
                reason = "checksum_mismatch"
    except KeyboardInterrupt:
        run["status"] = "interrupted"
        run["bytes"] = received or None
        reason = "interrupted"
    except (OSError, http.client.HTTPException) as error:
        reason = "timeout" if isinstance(error, TimeoutError) else type(error).__name__
        run["bytes"] = received or None
    finally:
        if connection is not None:
            connection.close()
    total = clock() - started
    run["total_seconds"] = round(total, 6)
    if reason is None:
        run["status"] = "ok"
        run["throughput_bits_per_second"] = round(received * 8 / max(total, 1e-9), 3)
    return run, reason


def measure_iperf3(arguments, *, execute=subprocess.run):
    run = run_document(
        "iperf3",
        "baseline",
        arguments.client,
        arguments.family,
        utc_now(),
        arguments.commit,
        None,
    )
    command = [
        "iperf3",
        "--json",
        "--reverse",
        "-4" if arguments.family == "ipv4" else "-6",
        "--client",
        arguments.server,
        "--port",
        str(arguments.port),
        "--time",
        str(arguments.seconds),
    ]
    try:
        result = execute(
            command, capture_output=True, text=True, timeout=arguments.seconds + 30, check=False
        )
        report = json.loads(result.stdout or "{}")
        received = report.get("end", {}).get("sum_received", {})
        if report.get("error") or result.returncode:
            return run, "iperf3_error"
        run.update(
            {
                "status": "ok",
                "total_seconds": round(float(received["seconds"]), 6),
                "bytes": int(received["bytes"]),
                "throughput_bits_per_second": round(float(received["bits_per_second"]), 3),
            }
        )
        return run, None
    except KeyboardInterrupt:
        run["status"] = "interrupted"
        return run, "interrupted"
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
        return run, "iperf3_unusable_report"


def write_run(run: dict, out_dir: Path) -> Path:
    stamp = run["started_at"].replace("-", "").replace(":", "")
    stem = f"{stamp}-{run['kind']}-{run['condition']}-{run['family']}-{run['client']}"
    content = (json.dumps(run, indent=2, sort_keys=True) + "\n").encode()
    out_dir.mkdir(parents=True, exist_ok=True)
    for number in range(1, 100):
        name = f"{stem}.json" if number == 1 else f"{stem}-{number}.json"
        target = out_dir / name
        if target.exists() or target.is_symlink():
            continue
        # The benchmarks reader skips dot files, so a partial copy is never read.
        temporary = out_dir / f".{name}.tmp"
        descriptor = os.open(
            temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o644
        )
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
        return target
    raise FileExistsError("Too many runs recorded in the same second")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    kinds = root.add_subparsers(dest="kind", required=True)
    for name in ("http", "iperf3"):
        command = kinds.add_parser(
            name, epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter
        )
        command.add_argument("--client", required=True, help="short lowercase label for this host")
        command.add_argument("--family", required=True, choices=sorted(FAMILIES))
        command.add_argument("--commit", help="deployed 40-character commit of the mirror")
        command.add_argument("--out-dir", type=Path, required=True)
        if name == "http":
            command.add_argument("--condition", required=True, choices=("direct", "cold", "warm"))
            command.add_argument("--url", required=True, help="https:// URL of the object")
            command.add_argument("--bytes", type=int, required=True, help="exact object size")
            command.add_argument("--sha256", required=True, help="expected object SHA-256")
            command.add_argument("--timeout", type=float, default=600.0)
        else:
            command.add_argument("--server", required=True)
            command.add_argument("--port", type=int, default=5201)
            command.add_argument("--seconds", type=int, default=10, choices=range(5, 61))
    return root


def validate(arguments) -> str | None:
    if not CLIENT.fullmatch(arguments.client):
        return "--client must be 1-40 lowercase letters, digits or hyphens"
    if arguments.commit is not None and not COMMIT.fullmatch(arguments.commit):
        return "--commit must be a full 40-character lowercase commit"
    if arguments.commit is None and not (
        arguments.kind == "http" and arguments.condition == "direct"
    ):
        return "--commit is required except for direct upstream runs"
    if arguments.kind == "http":
        url = urlsplit(arguments.url)
        if url.scheme != "https" or not url.hostname or url.query or url.fragment:
            return "--url must be a plain https:// URL"
        if not PATH.fullmatch(url.path) or ".." in url.path.split("/"):
            return "--url path contains unsupported characters"
        if not SHA256.fullmatch(arguments.sha256) or arguments.bytes <= 0:
            return "--sha256 must be 64 lowercase hex digits and --bytes positive"
        if not 0 < arguments.timeout <= 3600:
            return "--timeout must be between 0 and 3600 seconds"
    return None


def main(argv=None, **injected) -> int:
    root = parser()
    arguments = root.parse_args(argv)
    problem = validate(arguments)
    if problem:
        root.error(problem)
    # A missing tool is a setup problem, not a measured failure, so nothing is recorded.
    if arguments.kind == "iperf3" and "execute" not in injected and not shutil.which("iperf3"):
        root.error("iperf3 is not installed on this client")
    measure = measure_http if arguments.kind == "http" else measure_iperf3
    run, reason = measure(arguments, **injected)
    path = write_run(run, arguments.out_dir)
    summary = {
        key: run[key]
        for key in ("status", "ttfb_seconds", "total_seconds", "throughput_bits_per_second")
    }
    print(json.dumps({"file": str(path), "reason": reason, **summary}))
    return {"ok": 0, "failed": 1, "interrupted": 130}[run["status"]]


if __name__ == "__main__":
    sys.exit(main())
