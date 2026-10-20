"""Shared fixtures for the independent status collector tests."""

import json
from pathlib import Path
import sys
from threading import Lock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "status"))

from sudo_status import config  # noqa: E402
from sudo_status.probe import Reply  # noqa: E402

COMMIT = "f8de9ed7f138f1b06436838dcbd6959438bdbece"
ISO_SIZE = 3992977408
ISO_A = (
    "/iso/releases/debian-13-dvd-1-amd64/versions/"
    + "b" * 64
    + "-"
    + "5" * 12
    + "/debian-13.7.0-amd64-DVD-1.iso"
)
ISO_B = ISO_A.replace("b" * 64, "c" * 64)
START = 1793548800  # 2026-11-01T16:00:00Z


def json_reply(value, status=200, address="192.0.2.43"):
    return Reply(
        status=status,
        headers={"content-type": "application/json"},
        body=json.dumps(value).encode(),
        address=address,
        elapsed_ms=12,
    )


def head_reply(length, status=200, address="192.0.2.43"):
    return Reply(
        status=status, headers={"content-length": str(length)}, address=address, elapsed_ms=9
    )


def status_document(path=ISO_A, size=ISO_SIZE):
    return {
        "releases": [
            {"id": "ubuntu-24.04-server-amd64", "download_url": None, "bytes": None},
            {
                "id": config.ISO_RELEASE_ID,
                "download_url": f"https://{config.ORIGIN_HOST}{path}",
                "bytes": size,
            },
        ]
    }


def healthy_routes(path=ISO_A, size=ISO_SIZE):
    origin = config.ORIGIN_HOST
    return {
        ("www.cloudflare.com", "HEAD", "/"): lambda family: head_reply(0, status=301),
        ("www.google.com", "HEAD", "/"): lambda family: head_reply(0),
        (origin, "GET", "/readyz"): lambda family: json_reply({"status": "ready"}),
        (origin, "GET", "/api/v1/version"): lambda family: json_reply(
            {"version": "v0.3.0-prod.5", "commit": COMMIT, "environment": "production"}
        ),
        (origin, "HEAD", config.APT_PATH): lambda family: head_reply(255850),
        (origin, "GET", "/api/v1/status"): lambda family: json_reply(status_document(path, size)),
        (origin, "HEAD", path): lambda family: head_reply(size),
    }


class FakeRequester:
    def __init__(self, routes=None):
        self.routes = healthy_routes() if routes is None else routes
        self.calls = []
        self.lock = Lock()

    def request(self, host, method, path, family, *, body_limit=0):
        with self.lock:
            self.calls.append((host, method, path, family))
        route = self.routes.get((host, method, path))
        if route is None:
            return Reply(status=404, headers={}, address="192.0.2.43")
        return route(family)


class FakeClock:
    def __init__(self, now):
        self.now = float(now)

    def __call__(self):
        return self.now

    def wait(self, seconds):
        self.now += seconds
