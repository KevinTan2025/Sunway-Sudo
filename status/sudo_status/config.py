"""Frozen observation protocol. Changing a protocol value changes the protocol hash."""

import hashlib
import json

ORIGIN_HOST = "sudo.kevin.moe"
ORIGIN_PORT = 443
SLOT_SECONDS = 60
START_TOLERANCE_SECONDS = 30
CONNECT_TIMEOUT_SECONDS = 10
REQUEST_TIMEOUT_SECONDS = 15
JSON_BODY_LIMIT = 16 * 1024
STATUS_BODY_LIMIT = 1024 * 1024
APT_PATH = "/ubuntu/dists/noble/InRelease"
APT_MIN_BYTES = 1024
ISO_RELEASE_ID = "debian-13-dvd-1-amd64"
ISO_REFRESH_SECONDS = 600
CONTROL_HOSTS = ("www.cloudflare.com", "www.google.com")
USER_AGENT = "SUDO-status-probe/1 (+https://status.sudo.kevin.moe)"
FAMILIES = ("v4", "v6")
TARGETS = {
    "readyz": ("GET", "/readyz"),
    "version": ("GET", "/api/v1/version"),
    "apt": ("HEAD", APT_PATH),
    "iso": ("HEAD", None),
}
SERIES = tuple(f"{target}-{family}" for target in TARGETS for family in FAMILIES)
GROUPS = (
    ("website", "Website and API", ("readyz", "version")),
    ("apt", "APT packages", ("apt",)),
    ("iso", "ISO downloads", ("iso",)),
)
DOWN_AFTER_FAILURES = 3
UP_AFTER_SUCCESSES = 2
CLOCK_CHECK_SECONDS = 600
OUTCOMES = ("success", "failure", "missing")


def protocol():
    return {
        "origin": f"https://{ORIGIN_HOST}:{ORIGIN_PORT}",
        "slot_seconds": SLOT_SECONDS,
        "start_tolerance_seconds": START_TOLERANCE_SECONDS,
        "connect_timeout_seconds": CONNECT_TIMEOUT_SECONDS,
        "request_timeout_seconds": REQUEST_TIMEOUT_SECONDS,
        "json_body_limit": JSON_BODY_LIMIT,
        "families": list(FAMILIES),
        "targets": {
            name: {"method": method, "path": path} for name, (method, path) in TARGETS.items()
        },
        "conditions": {
            "readyz": 'HTTP 200, application/json, body exactly {"status":"ready"}',
            "version": "HTTP 200, application/json, environment=production, valid version and commit",
            "apt": f"HTTP 200, Content-Length >= {APT_MIN_BYTES}",
            "iso": "HTTP 200, Content-Length equals the bytes advertised by /api/v1/status",
        },
        "iso_release_id": ISO_RELEASE_ID,
        "iso_refresh_seconds": ISO_REFRESH_SECONDS,
        "control_hosts": list(CONTROL_HOSTS),
        "classification": (
            "success when the condition holds; failure when it does not and the same-family "
            "control check succeeded in the same slot; otherwise missing"
        ),
        "redirects": "never followed; a redirect is a failed condition",
    }


def protocol_hash():
    encoded = json.dumps(protocol(), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()
