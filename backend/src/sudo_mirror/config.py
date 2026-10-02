"""Explicit, environment-backed application settings."""

from dataclasses import dataclass
import os
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__


@dataclass(frozen=True)
class Settings:
    db_path: Path
    environment: str = "development"
    version: str = __version__
    commit: str = "unknown"
    public_base_url: str | None = None
    trust_proxy_auth: bool = False
    package_max_age_seconds: int = 900
    metrics_max_age_seconds: int = 180

    def __post_init__(self) -> None:
        object.__setattr__(self, "db_path", Path(self.db_path))
        if not self.environment or not self.version or not self.commit:
            raise ValueError("Environment, version and commit must not be empty")
        if not 60 <= self.package_max_age_seconds <= 86400 or not 60 <= self.metrics_max_age_seconds <= 86400:
            raise ValueError("Invalid observation freshness limits")
        if self.public_base_url:
            parts = urlsplit(self.public_base_url)
            if (parts.scheme != "https" or not parts.hostname or parts.username
                    or parts.password or parts.query or parts.fragment
                    or parts.path not in ("", "/")):
                raise ValueError("SUDO_PUBLIC_BASE_URL must be an HTTPS origin")
            object.__setattr__(self, "public_base_url", self.public_base_url.rstrip("/"))

    @classmethod
    def from_env(cls) -> "Settings":
        state_dir = Path(os.environ.get("SUDO_STATE_DIR", "/var/lib/sudo-mirror"))
        return cls(
            db_path=Path(os.environ.get("SUDO_DB_PATH", str(state_dir / "state.sqlite3"))),
            environment=os.environ.get("SUDO_ENVIRONMENT", "development"),
            version=os.environ.get("SUDO_VERSION", __version__),
            commit=os.environ.get("SUDO_COMMIT", "unknown"),
            public_base_url=os.environ.get("SUDO_PUBLIC_BASE_URL") or None,
            trust_proxy_auth=os.environ.get("SUDO_TRUST_PROXY_AUTH", "0") == "1",
            package_max_age_seconds=int(os.environ.get("SUDO_PACKAGE_MAX_AGE_SECONDS", "900")),
            metrics_max_age_seconds=int(os.environ.get("SUDO_METRICS_MAX_AGE_SECONDS", "180")),
        )
