from dataclasses import dataclass
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .trust import IntegrityError

OFFICIAL_HOSTS = {"releases.ubuntu.com", "cdimage.debian.org"}
# cdimage.debian.org redirects image requests to one of the Academic Computer Club's
# Umea download hosts (gemmei, saimei, ...), and the chosen host changes over time.
# Only a single DNS label under ftp.acc.umu.se is accepted; the object itself is still
# verified against the signed SHA256SUMS before publication.
DEBIAN_IMAGE_BACKEND = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ftp\.acc\.umu\.se")


def is_debian_image_host(hostname: str | None) -> bool:
    return hostname == "cdimage.debian.org" or bool(
        hostname and DEBIAN_IMAGE_BACKEND.fullmatch(hostname)
    )


def is_official_host(hostname: str | None) -> bool:
    return hostname in OFFICIAL_HOSTS or is_debian_image_host(hostname)


METADATA_LIMIT = 1024 * 1024


def approved_url(url: str, *, fixture: bool = False) -> str:
    parts = urlsplit(url)
    if (
        parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or "\\" in url
        or "%" in parts.path
    ):
        raise IntegrityError("Unapproved source URL")
    if fixture:
        valid = parts.scheme == "http" and parts.hostname == "127.0.0.1"
    else:
        valid = (
            parts.scheme == "https"
            and is_official_host(parts.hostname)
            and parts.port in (None, 443)
        )
    if not valid or any(part in (".", "..") for part in parts.path.split("/")):
        raise IntegrityError("Source is outside the approved distribution origins")
    return url


class StrictRedirect(HTTPRedirectHandler):
    def __init__(self, fixture: bool):
        self.fixture = fixture

    def redirect_request(self, request, response, code, message, headers, newurl):
        approved_url(newurl, fixture=self.fixture)
        return super().redirect_request(request, response, code, message, headers, newurl)


class MetadataClient:
    def __init__(self, *, fixture: bool = False):
        self.fixture = fixture
        self.opener = build_opener(StrictRedirect(fixture))

    def get(self, url: str) -> bytes:
        approved_url(url, fixture=self.fixture)
        request = Request(
            url, headers={"User-Agent": "SUDO-mirror/0.1", "Accept-Encoding": "identity"}
        )
        with self.opener.open(request, timeout=30) as response:
            content = response.read(METADATA_LIMIT + 1)
        if len(content) > METADATA_LIMIT:
            raise IntegrityError("Distribution metadata exceeded the bounded request size")
        return content

    def size(self, url: str, *, maximum: int) -> int:
        return self.probe(url, maximum=maximum)[0]

    def probe(self, url: str, *, maximum: int) -> tuple[int, str]:
        approved_url(url, fixture=self.fixture)
        request = Request(url, method="HEAD", headers={"Accept-Encoding": "identity"})
        with self.opener.open(request, timeout=30) as response:
            raw_size = response.headers.get("Content-Length", "")
            destination = approved_url(response.geturl(), fixture=self.fixture)
        if not raw_size.isdecimal() or not 0 < int(raw_size) <= maximum:
            raise IntegrityError("The upstream object has no acceptable declared size")
        return int(raw_size), destination


class DirectoryLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.links.extend(value for key, value in attrs if key == "href" and value)


def latest_debian_directory(major: str, pages: dict[str, bytes]) -> str:
    candidates = []
    for root, content in pages.items():
        parser = DirectoryLinks()
        parser.feed(content.decode("utf-8"))
        for href in parser.links:
            if re.fullmatch(re.escape(major) + r"(?:\.[0-9]+){1,2}/", href):
                candidates.append(
                    (tuple(map(int, href.strip("/").split("."))), urljoin(root, href))
                )
    if not candidates:
        raise IntegrityError("The requested Debian release was not found in official directories")
    return max(candidates)[1] + "amd64/iso-dvd/"


@dataclass(frozen=True)
class ManifestImage:
    filename: str
    sha256: str
    point_version: str


def select_image(
    manifest: bytes, *, distribution: str, version: str, variant: str
) -> ManifestImage:
    if distribution == "Ubuntu":
        flavor = (
            "desktop" if variant == "desktop" else "live-server" if variant == "server" else None
        )
        if flavor is None:
            raise IntegrityError("Unsupported Ubuntu image variant")
        pattern = rf"ubuntu-({re.escape(version)}(?:\.[0-9]+)*)-{flavor}-amd64\.iso"
    elif distribution == "Debian" and variant == "dvd-1":
        pattern = rf"debian-({re.escape(version)}(?:\.[0-9]+)+)-amd64-DVD-1\.iso"
    else:
        raise IntegrityError("Unsupported distribution or image variant")
    images = {}
    for line in manifest.decode("utf-8", errors="strict").splitlines():
        entry = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]([^\r\n]+)", line)
        if not entry:
            continue
        match = re.fullmatch(pattern, entry[2])
        if match:
            image = ManifestImage(entry[2], entry[1].lower(), match[1])
            if image.filename in images and images[image.filename].sha256 != image.sha256:
                raise IntegrityError("Conflicting checksums for one ISO filename")
            images[image.filename] = image
    if not images:
        raise IntegrityError("No matching ISO exists in the verified checksum manifest")
    return max(images.values(), key=lambda image: tuple(map(int, image.point_version.split("."))))
