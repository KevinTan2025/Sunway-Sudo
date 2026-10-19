import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

MAX_TRANSFER_BYTES = 10 * 1024**3

UBUNTU_SIGNERS = ("843938DF228D22F7B3742BC0D94AA3F0EFE21092",)
DEBIAN_SIGNERS = (
    "DF9B9C49EAA9298432589D76DA87E80D6294BE9B",
    "10460DAD76165AD81FBC0CE9988021A964E6EA7D",
)


@dataclass(frozen=True)
class IsoSettings:
    staging_root: Path
    published_root: Path
    lock_root: Path
    keyrings: dict[str, Path]
    public_base_url: str
    enabled_transfers: tuple[str, ...] = ()
    fingerprints: dict[str, tuple[str, ...]] = field(
        default_factory=lambda: {"Ubuntu": UBUNTU_SIGNERS, "Debian": DEBIAN_SIGNERS}
    )
    gpgv_binary: str = "/usr/bin/gpgv"
    tunasync_binary: str = "/usr/local/bin/tunasync"
    curl_binary: str = "/usr/bin/curl"
    rsync_binary: str = "/usr/bin/rsync"
    min_free_bytes: int = 2 * 1024**3
    max_iso_bytes: int = 8 * 1024**3
    max_staging_bytes: int = 10 * 1024**3
    max_published_bytes: int = 12 * 1024**3
    rollback_retention_seconds: int = 86400
    timeout_seconds: int = 4 * 3600
    lease_seconds: int = 120
    heartbeat_seconds: int = 20
    fixture: bool = False
    fixture_sources: dict[str, str] = field(default_factory=dict)
    fixture_rsync_sources: dict[str, str] = field(default_factory=dict)

    def __post_init__(self):
        if (
            self.min_free_bytes < 0
            or type(self.max_iso_bytes) is not int
            or not 0 < self.max_iso_bytes <= MAX_TRANSFER_BYTES
            or self.max_staging_bytes <= 0
            or self.max_published_bytes <= 0
            or self.rollback_retention_seconds < 0
        ):
            raise ValueError("Invalid ISO capacity bounds")
        if not 1 <= self.heartbeat_seconds < self.lease_seconds / 2 or self.timeout_seconds < 10:
            raise ValueError("Invalid ISO timeouts")
        for values in self.fingerprints.values():
            if not values or any(not re.fullmatch(r"[A-F0-9]{40}", value) for value in values):
                raise ValueError("Signing fingerprints must be full uppercase 40-digit values")
        if not self.fixture and (self.fixture_sources or self.fixture_rsync_sources):
            raise ValueError("Fixture sources cannot be enabled in upstream mode")
        for source in self.fixture_rsync_sources.values():
            parts = urlsplit(source)
            if (
                parts.scheme != "rsync"
                or parts.hostname != "127.0.0.1"
                or parts.username
                or parts.password
                or parts.query
                or parts.fragment
                or "\\" in source
                or "%" in source
                or parts.port is not None
                and not 1 <= parts.port <= 65535
                or any(part in (".", "..") for part in parts.path.split("/"))
                or not re.fullmatch(r"/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+\.iso", parts.path)
            ):
                raise ValueError("Fixture rsync sources must be exact loopback ISO objects")
        origin = urlsplit(self.public_base_url)
        if (
            origin.scheme != "https"
            or not origin.hostname
            or origin.username
            or origin.password
            or origin.path not in ("", "/")
            or origin.query
            or origin.fragment
        ):
            raise ValueError("The public ISO origin must be a plain HTTPS origin")
        if set(self.keyrings) != {"Ubuntu", "Debian"} or set(self.fingerprints) != {
            "Ubuntu",
            "Debian",
        }:
            raise ValueError("Both distribution keyrings and signer sets are required")
        if not self.fixture and self.fingerprints != {
            "Ubuntu": UBUNTU_SIGNERS,
            "Debian": DEBIAN_SIGNERS,
        }:
            raise ValueError(
                "Upstream signing identities must match the reviewed distribution pins"
            )
        for release_id in self.enabled_transfers:
            if not re.fullmatch(
                r"(?:ubuntu-(?:22\.04|24\.04|26\.04)-(?:server|desktop)|debian-(?:11|12|13)-dvd-1)-amd64",
                release_id,
            ):
                raise ValueError("Unknown enabled release")
        if self.staging_root == self.published_root or self.lock_root in (
            self.staging_root,
            self.published_root,
        ):
            raise ValueError("Runtime directories must be separate")

    @classmethod
    def load(cls, path: Path) -> "IsoSettings":
        with path.open("rb") as source:
            config = tomllib.load(source)
        for name in ("staging_root", "published_root", "lock_root"):
            config[name] = Path(config[name])
        config["keyrings"] = {key: Path(value) for key, value in config["keyrings"].items()}
        config["enabled_transfers"] = tuple(config.get("enabled_transfers", ()))
        if "fingerprints" in config:
            config["fingerprints"] = {
                key: tuple(value) for key, value in config["fingerprints"].items()
            }
        return cls(**config)
