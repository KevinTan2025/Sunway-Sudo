"""Success conditions for the frozen targets."""

import json
import re
from typing import NamedTuple
from urllib.parse import urlsplit

from . import config

VERSION = re.compile(
    r"v?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-(?:dev|prod|alpha|beta|rc)\.\d{1,6})?|dev-[0-9a-f]{12}"
)
COMMIT = re.compile(r"[0-9a-f]{40}")
ISO_PATH = re.compile(
    r"/iso/releases/(?P<release>[a-z0-9.-]{1,64}-amd64)/versions/[a-f0-9]{64}-[a-f0-9]{12}/"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.iso"
)


class Verdict(NamedTuple):
    ok: bool
    reason: str
    version: str | None = None
    commit: str | None = None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_field")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("invalid_json")


def json_document(reply):
    if reply.reason is not None:
        raise ValueError(reply.reason)
    if reply.status != 200:
        raise ValueError("unexpected_http_status")
    media = reply.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media != "application/json":
        raise ValueError("unexpected_content_type")
    try:
        return json.loads(
            reply.body.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except (ValueError, UnicodeError):
        raise ValueError("invalid_json") from None


def readyz(reply):
    try:
        value = json_document(reply)
    except ValueError as error:
        return Verdict(False, str(error))
    if value != {"status": "ready"}:
        return Verdict(False, "not_ready")
    return Verdict(True, "ready")


def version(reply):
    try:
        value = json_document(reply)
    except ValueError as error:
        return Verdict(False, str(error))
    if not isinstance(value, dict) or value.get("environment") != "production":
        return Verdict(False, "environment_mismatch")
    release, commit = value.get("version"), value.get("commit")
    if (
        not isinstance(release, str)
        or not isinstance(commit, str)
        or not VERSION.fullmatch(release)
        or not COMMIT.fullmatch(commit)
    ):
        return Verdict(False, "version_shape")
    return Verdict(True, "production_release", release, commit)


def content_length(reply):
    value = reply.headers.get("content-length", "")
    return int(value) if value.isascii() and value.isdigit() and len(value) <= 15 else None


def head_condition(reply):
    if reply.reason is not None:
        return reply.reason
    if reply.status != 200:
        return "unexpected_http_status"
    if content_length(reply) is None:
        return "content_length_missing"
    return None


def apt(reply):
    reason = head_condition(reply)
    if reason is None and content_length(reply) < config.APT_MIN_BYTES:
        reason = "content_length_too_small"
    return Verdict(reason is None, reason or "metadata_available")


def iso(reply, expected_bytes):
    reason = head_condition(reply)
    if reason is None and content_length(reply) != expected_bytes:
        reason = "content_length_mismatch"
    return Verdict(reason is None, reason or "image_available")


def iso_location(payload, release_id=config.ISO_RELEASE_ID):
    """Return the path and size of the currently published image for one release."""
    rows = payload.get("releases") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise ValueError("status_shape")
    matches = [row for row in rows if isinstance(row, dict) and row.get("id") == release_id]
    if len(matches) != 1:
        raise ValueError("iso_release_absent")
    url, size = matches[0].get("download_url"), matches[0].get("bytes")
    if not isinstance(url, str) or type(size) is not int or size <= 0:
        raise ValueError("iso_not_published")
    parsed = urlsplit(url)
    match = ISO_PATH.fullmatch(parsed.path)
    if (
        parsed.scheme != "https"
        or parsed.netloc != config.ORIGIN_HOST
        or parsed.query
        or parsed.fragment
        or match is None
        or match["release"] != release_id
    ):
        raise ValueError("iso_url_shape")
    return parsed.path, size
