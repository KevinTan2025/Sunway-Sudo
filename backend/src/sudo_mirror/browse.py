"""Bounded browsing of supported upstream directories and verified ISO URLs."""

from collections import OrderedDict
import codecs
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass
from html.parser import HTMLParser
import http.client
from ipaddress import ip_address
import json
import re
import socket
import threading
import time
from urllib.parse import urlsplit

from .config import Settings
from .database import check_schema, connect
from .status import build_status
from .timestamps import utc

ORIGINS = {
    "ubuntu": ("archive.ubuntu.com", "/ubuntu"),
    "ubuntu-security": ("security.ubuntu.com", "/ubuntu"),
    "debian": ("deb.debian.org", "/debian"),
    "debian-security": ("security.debian.org", "/debian-security"),
}
COMPONENTS = {
    "ubuntu": {"main", "restricted", "universe", "multiverse"},
    "debian": {"main", "contrib", "non-free", "non-free-firmware"},
}
SUITES = {"ubuntu": ("jammy", "noble", "resolute"), "debian": ("bullseye", "bookworm", "trixie")}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:@~_-]{0,254}")
POOL_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{0,254}")
EXTENSION = r"(?:\.(?:xz|gz|bz2|lz4|zst))?"
READ_LIMIT = 2 * 1024 * 1024
POOL_READ_LIMIT = 16 * 1024 * 1024
ENTRY_LIMIT = 10000
POOL_ANCHOR_LIMIT = 65536
PENDING_HTML_LIMIT = 64 * 1024
PARSE_CHUNK_SIZE = 16384
DEADLINE = 8
CACHE_TTL = 30
CACHE_BYTES = 4 * 1024 * 1024


class BrowseError(Exception):
    def __init__(self, status: int, message: str):
        self.status, self.message = status, message
        super().__init__(message)


def canonical(path: str) -> str:
    if (
        not isinstance(path, str)
        or not 1 <= len(path) <= 1024
        or not path.startswith("/")
        or not path.endswith("/")
        or "//" in path
        or any(
            not NAME.fullmatch(part) or part in (".", "..")
            for part in path.strip("/").split("/")
            if part
        )
    ):
        raise BrowseError(400, "A canonical directory path is required")
    return path


def _apt(path: str, *, directory: bool) -> bool:
    """Subset of existing download guards; never creates new file permissions."""
    parts = path.strip("/").split("/")
    route = parts.pop(0)
    if route not in ORIGINS:
        return False
    family = route.split("-")[0]
    if not parts:
        return directory
    tree, *rest = parts
    if tree == "pool":
        if route == "debian-security" and rest and rest[0] == "updates":
            rest = rest[1:]
        if not rest:
            return directory
        if rest[0] not in COMPONENTS[family]:
            return False
        if len(rest) == 1:
            return directory
        if not POOL_NAME.fullmatch(rest[1]):
            return False
        if len(rest) == 2:
            return directory
        if not POOL_NAME.fullmatch(rest[2]):
            return False
        if len(rest) == 3:
            return directory
        return (
            not directory
            and len(rest) == 4
            and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+:~_-]*_(amd64|all)\.deb", rest[3]))
        )
    if tree != "dists":
        return False
    if not rest:
        return directory
    suites = (
        {suite + "-security" for suite in SUITES[family]}
        if route.endswith("-security")
        else {suite + suffix for suite in SUITES[family] for suffix in ("", "-updates")}
    )
    if rest[0] not in suites:
        return False
    if len(rest) == 1:
        return directory
    if len(rest) == 2 and not directory and rest[1] in ("InRelease", "Release", "Release.gpg"):
        return True
    if rest[1] not in COMPONENTS[family]:
        return False
    if len(rest) == 2:
        return directory
    category = rest[2]
    if category not in ("binary-amd64", "binary-all", "source", "i18n", "dep11", "cnf"):
        return False
    if len(rest) == 3:
        return directory
    tail = rest[3:]
    if category in ("binary-amd64", "binary-all", "source") and tail[0] in (
        "Packages.diff",
        "Sources.diff",
    ):
        tail = tail[1:]
        if not tail:
            return directory
        if len(tail) == 1 and not directory and NAME.fullmatch(tail[0]):
            return True
    if tail[0] == "by-hash":
        if len(tail) == 1:
            return directory
        if tail[1] not in ("SHA256", "SHA512"):
            return False
        if len(tail) == 2:
            return directory
        return (
            not directory
            and len(tail) == 3
            and bool(
                re.fullmatch(
                    r"[a-fA-F0-9]{" + ("64" if tail[1] == "SHA256" else "128") + r"}", tail[2]
                )
            )
        )
    if len(tail) != 1 or directory:
        return False
    leaf = tail[0]
    if category in ("binary-amd64", "binary-all", "source"):
        return bool(re.fullmatch(r"(?:Release|Packages|Sources)" + EXTENSION, leaf))
    patterns = {
        "i18n": r"Translation-[A-Za-z0-9_-]+",
        "dep11": r"(?:Components-amd64\.yml|icons-[A-Za-z0-9@_-]+\.tar)",
        "cnf": r"Commands-amd64",
    }
    return bool(re.fullmatch(patterns[category] + EXTENSION, leaf))


def upstream_limits(path: str) -> tuple[int, int]:
    # Pool indexes contain every upstream architecture before our file filter.
    # Keep the larger transport/work budget separate from retained entries.
    if len(path.split("/")) > 2 and path.split("/")[2] == "pool":
        return POOL_READ_LIMIT, POOL_ANCHOR_LIMIT
    return READ_LIMIT, ENTRY_LIMIT + 32


def entry(name: str, href: str, directory: bool, *, size=None, label=None, modified=None) -> dict:
    return {
        "name": name,
        "type": "directory" if directory else "file",
        "href": href,
        "size_bytes": size,
        "size_label": label,
        "modified_label": modified,
    }


class DirectoryParser(HTMLParser):
    def __init__(self, path: str, *, deadline: float | None = None):
        super().__init__(convert_charrefs=True)
        self.path, self.items, self.current, self.metadata = path, {}, None, ""
        self.deadline = deadline
        _, self.anchor_limit = upstream_limits(path)
        self.anchors = 0
        self.in_anchor = False
        self.in_heading = False
        self.heading = ""
        self.is_index = False

    def check_deadline(self):
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise TimeoutError("Origin parse deadline exceeded")

    def check_buffer(self):
        # Recent HTMLParser versions defer feeds in a separate pending list
        # before joining rawdata. Count both buffers, including before close.
        buffered = len(self.rawdata) + getattr(self, "_pending_len", 0)
        if buffered > PENDING_HTML_LIMIT:
            raise BrowseError(502, "Official upstream directory markup exceeds the parsing limit")

    def feed(self, data):
        # Small feeds bound temporary growth as well as retained parser state.
        for offset in range(0, len(data), PARSE_CHUNK_SIZE):
            self.check_deadline()
            self.check_buffer()
            super().feed(data[offset : offset + PARSE_CHUNK_SIZE])
            self.check_buffer()
            self.check_deadline()

    def close(self):
        self.check_deadline()
        self.check_buffer()
        super().close()
        self.check_buffer()
        self.check_deadline()

    def finish(self):
        if self.current is None:
            return
        text = self.metadata
        modified = re.search(r"(?<!\d)(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})(?!\d)", text)
        label = re.search(
            r"(?:^|\s)(\d+(?:\.\d+)?[KMGTPE]?)(?:\s|$)", text[modified.end() :] if modified else ""
        )
        if modified:
            self.current["modified_label"] = " ".join(modified[1].split())
        if label and self.current["type"] == "file":
            value = label[1]
            self.current["size_label"] = value
            if value.isdecimal():
                self.current["size_bytes"] = int(value) if int(value) <= 2**53 - 1 else None
        self.current = None
        self.metadata = ""

    def handle_starttag(self, tag, attributes):
        if tag in ("title", "h1"):
            self.in_heading = True
            self.heading = ""
        if tag != "a":
            return
        self.finish()
        self.in_anchor = True
        self.anchors += 1
        if self.anchors > self.anchor_limit:
            raise BrowseError(502, "Upstream directory exceeds the supported listing limit")
        attrs = dict(attributes)
        href = attrs.get("href", "")
        directory = href.endswith("/")
        name = href[:-1] if directory else href
        if not NAME.fullmatch(name) or name in (".", ".."):
            return
        path = self.path + href
        if not _apt(path, directory=directory) or path in self.items:
            return
        if len(self.items) >= ENTRY_LIMIT:
            raise BrowseError(502, "Upstream directory exceeds the supported listing limit")
        self.current = entry(name, path, directory)
        self.items[path] = self.current

    def handle_endtag(self, tag):
        if tag in ("title", "h1"):
            self.in_heading = False
        if tag == "a":
            self.in_anchor = False
        elif tag == "td" and self.current is not None:
            self.metadata = (self.metadata + " ")[:256]
        elif tag in ("tr", "pre"):
            self.finish()

    def handle_data(self, data):
        if self.in_heading:
            self.heading += data[: 256 - len(self.heading)]
            if self.heading.lstrip().lower().startswith("index of "):
                self.is_index = True
        if self.current is not None and not self.in_anchor:
            self.metadata += data[: 256 - len(self.metadata)]


class OriginConnection(http.client.HTTPSConnection):
    def connect(self):
        # Resolve only a fixed official host, reject private/link-local targets,
        # and connect the reviewed numeric address without a second DNS lookup.
        addresses = socket.getaddrinfo(self.host, 443, type=socket.SOCK_STREAM)
        if not addresses or any(not ip_address(item[4][0]).is_global for item in addresses):
            raise OSError("Official origin resolved outside public address space")
        deadline = time.monotonic() + 3
        for family, kind, protocol, _, address in addresses:
            sock = socket.socket(family, kind, protocol)
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Origin connect deadline exceeded")
                sock.settimeout(remaining)
                sock.connect(address)
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
                return
            except OSError:
                sock.close()
        raise OSError("Official origin unavailable")


def fetch(path: str) -> list[dict]:
    canonical(path)
    if not _apt(path, directory=True):
        raise BrowseError(404, "Directory is outside the supported repository scope")
    route, _, suffix = path[1:].partition("/")
    host, prefix = ORIGINS[route]
    read_limit, _ = upstream_limits(path)
    connection = OriginConnection(host, timeout=3)
    deadline = time.monotonic() + DEADLINE
    try:
        connection.request(
            "GET", prefix + "/" + suffix, headers={"Accept": "text/html", "Connection": "close"}
        )
        response = connection.getresponse()
        if response.status != 200:
            raise BrowseError(502, "Official upstream directory is unavailable")
        if (
            response.getheader("Content-Type", "").split(";", 1)[0].strip().lower() != "text/html"
            or response.getheader("Content-Encoding", "identity") != "identity"
        ):
            raise BrowseError(502, "Official upstream did not return a directory listing")
        declared = response.getheader("Content-Length")
        if declared is not None and (
            len(declared) > 20
            or not declared.isascii()
            or not declared.isdecimal()
            or int(declared) > read_limit
        ):
            raise BrowseError(502, "Upstream directory exceeds the supported listing limit")
        parser = DirectoryParser(path, deadline=deadline)
        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        size = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Origin read deadline exceeded")
            if connection.sock is not None:
                connection.sock.settimeout(min(3, remaining))
            block = response.read1(min(PARSE_CHUNK_SIZE, read_limit + 1 - size))
            if not block:
                break
            size += len(block)
            if size > read_limit:
                raise BrowseError(502, "Upstream directory exceeds the supported listing limit")
            parser.feed(decoder.decode(block))
        if declared is not None and size != int(declared):
            raise BrowseError(502, "Official upstream directory response was incomplete")
        parser.feed(decoder.decode(b"", final=True))
        parser.close()
        parser.finish()
        if not parser.is_index:
            raise BrowseError(502, "Official upstream did not return a directory index")
        if len(parser.items) > ENTRY_LIMIT:
            raise BrowseError(502, "Upstream directory exceeds the supported listing limit")
        return list(parser.items.values())
    except (OSError, http.client.HTTPException, UnicodeError):
        raise BrowseError(502, "Official upstream directory could not be read") from None
    finally:
        connection.close()


@dataclass
class Cached:
    observed_at: float
    expires: float
    entries: list[dict]
    bytes: int


class Browser:
    def __init__(self):
        self.cache = OrderedDict()
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(2)
        self.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="directory-fetch")

    def upstream(self, path: str) -> tuple[list[dict], float]:
        with self.lock:
            cached = self.cache.get(path)
            if cached and cached.expires > time.monotonic():
                self.cache.move_to_end(path)
                return cached.entries, cached.observed_at
            self.cache.pop(path, None)
        if not self.slots.acquire(blocking=False):
            raise BrowseError(503, "Directory browsing is busy; try again shortly")
        try:
            future = self.executor.submit(fetch, path)
        except RuntimeError:
            self.slots.release()
            raise BrowseError(503, "Directory browsing is unavailable") from None
        future.add_done_callback(lambda _: self.slots.release())
        try:
            entries = future.result(timeout=DEADLINE)
        except FutureTimeout:
            raise BrowseError(502, "Official upstream directory request timed out") from None
        observed = time.time()
        size = len(json.dumps(entries).encode())
        with self.lock:
            if size <= CACHE_BYTES:
                self.cache[path] = Cached(observed, time.monotonic() + CACHE_TTL, entries, size)
                while (
                    len(self.cache) > 8
                    or sum(item.bytes for item in self.cache.values()) > CACHE_BYTES
                ):
                    self.cache.popitem(last=False)
        return entries, observed

    def close(self):
        self.executor.shutdown(wait=False, cancel_futures=True)


def _isos(settings: Settings, now: float) -> dict[str, dict]:
    # Status supplies the same fresh required-mount gating used on the dashboard.
    status = build_status(settings, now=now)
    with connect(settings.db_path, readonly=True) as connection:
        check_schema(connection)
        committed = {
            (row["release_id"], row["directory_name"])
            for row in connection.execute(
                "SELECT p.release_id,p.directory_name FROM iso_publications p JOIN releases r ON r.id=p.release_id "
                "WHERE p.state='committed' AND p.fingerprint=r.published_fingerprint"
            )
        }
    files = {}
    for release in status["releases"]:
        if not release["verified_at"] or not release["published_at"] or not release["download_url"]:
            continue
        for key in ("download_url", "checksum_url", "signature_url"):
            if not release[key]:
                continue
            path = urlsplit(release[key]).path
            parts = path.strip("/").split("/")
            if (
                len(parts) != 6
                or parts[:2] != ["iso", "releases"]
                or parts[2] != release["id"]
                or parts[3] != "versions"
                or (parts[2], parts[4]) not in committed
            ):
                continue
            if not re.fullmatch(r"[a-f0-9]{64}-[a-f0-9]{12}", parts[4]) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9._-]*\.iso|SHA256SUMS(?:\.gpg|\.sign)?", parts[5]
            ):
                continue
            files[path] = entry(
                parts[-1],
                path,
                False,
                size=release["bytes"] if key == "download_url" else None,
                modified=release["published_at"],
            )
    return files


def listing(browser: Browser, settings: Settings, path: str, offset: int, limit: int) -> dict:
    canonical(path)
    if not 0 <= offset <= ENTRY_LIMIT or not 1 <= limit <= 200:
        raise BrowseError(400, "Invalid directory pagination")
    now = time.time()
    if path == "/":
        kind, observed = "root", None
        entries = [entry(name, f"/{name}/", True) for name in (*ORIGINS, "iso")]
        notice = "Supported repository entry points. APT files are cached on demand; a listing does not mean a file is cached."
    elif path.startswith("/iso/"):
        kind, observed = "iso", now
        files, children = _isos(settings, now), {}
        for filename, item in files.items():
            if not filename.startswith(path):
                continue
            suffix = filename[len(path) :]
            name, separator, _ = suffix.partition("/")
            href = path + name + ("/" if separator else "")
            children[href] = entry(name, href, True) if separator else item
        if not children and path != "/iso/":
            raise BrowseError(404, "No current verified publication exists in this directory")
        entries = list(children.values())
        notice = "Only current verified publications with fresh storage availability are listed. Staging and unverified files are never listed."
    elif _apt(path, directory=True):
        kind = "apt"
        entries, observed = browser.upstream(path)
        notice = "Supported entries from the official upstream directory, not local cache inventory. Downloads use the on-demand cache; signed APT metadata is the package integrity authority."
    else:
        raise BrowseError(404, "Directory is outside the supported repository scope")
    entries = sorted(
        entries,
        key=lambda item: (item["type"] != "directory", item["name"].casefold(), item["name"]),
    )
    return {
        "path": path,
        "parent": path.rstrip("/").rsplit("/", 1)[0] + "/" if path != "/" else None,
        "kind": kind,
        "observed_at": utc(observed),
        "entries": entries[offset : offset + limit],
        "total": len(entries),
        "offset": offset,
        "limit": limit,
        "has_more": offset + limit < len(entries),
        "notice": notice,
    }
