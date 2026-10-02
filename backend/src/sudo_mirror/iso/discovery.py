from hashlib import sha256
from pathlib import Path
from urllib.parse import urljoin
from uuid import uuid4

from ..database import check_schema, connect, transaction
from ..queue import Queue
from ..timestamps import timestamp
from .config import IsoSettings
from .sources import MetadataClient, latest_debian_directory, select_image
from .trust import IntegrityError, verify_signature


class Discovery:
    def __init__(self, db_path: Path, settings: IsoSettings):
        self.db_path, self.settings = Path(db_path), settings
        self.client = MetadataClient(fixture=settings.fixture)
        self.directory_cache = {}

    def _directory(self, release: dict) -> str:
        if self.settings.fixture:
            try:
                return self.settings.fixture_sources[release["id"]].rstrip("/") + "/"
            except KeyError:
                raise IntegrityError(
                    "No isolated fixture source is configured for this release"
                ) from None
        if release["distribution"] == "Ubuntu":
            return f"https://releases.ubuntu.com/{release['version']}/"
        roots = (
            "https://cdimage.debian.org/debian-cd/",
            "https://cdimage.debian.org/cdimage/archive/",
        )
        for root in roots:
            if root not in self.directory_cache:
                self.directory_cache[root] = self.client.get(root)
        return latest_debian_directory(release["version"], self.directory_cache)

    def check(self, release_id: str, *, now: float | None = None) -> dict:
        stamp = timestamp(now)
        with connect(self.db_path, readonly=True) as connection:
            check_schema(connection)
            row = connection.execute(
                "SELECT * FROM releases WHERE id = ?", (release_id,)
            ).fetchone()
        if row is None:
            raise ValueError("Unknown release")
        release = dict(row)
        token = uuid4().hex
        with transaction(self.db_path) as connection:
            connection.execute(
                "UPDATE releases SET discovery_token=?,transfer_enabled=?,state=CASE WHEN state IN ('SYNCING','VERIFYING','PUBLISHING') "
                "THEN state ELSE 'CHECKING' END WHERE id=?",
                (token, int(release_id in self.settings.enabled_transfers), release_id),
            )
        try:
            directory = self._directory(release)
            manifest_url = urljoin(directory, "SHA256SUMS")
            signature_name = (
                "SHA256SUMS.gpg" if release["distribution"] == "Ubuntu" else "SHA256SUMS.sign"
            )
            manifest = self.client.get(manifest_url)
            signature = self.client.get(urljoin(directory, signature_name))
            signer = verify_signature(
                manifest,
                signature,
                keyring=self.settings.keyrings[release["distribution"]],
                allowed_fingerprints=self.settings.fingerprints[release["distribution"]],
                gpgv_binary=self.settings.gpgv_binary,
            )
            image = select_image(
                manifest,
                distribution=release["distribution"],
                version=release["version"],
                variant=release["variant"],
            )
            source_url = urljoin(directory, image.filename)
            size, source_url = self.client.probe(source_url, maximum=self.settings.max_iso_bytes)
            fingerprint = sha256(manifest).hexdigest()
            provenance = "fixture" if self.settings.fixture else "upstream"
            queued = None
            with transaction(self.db_path) as connection:
                current = connection.execute(
                    "SELECT * FROM releases WHERE id=?", (release_id,)
                ).fetchone()
                if current["discovery_token"] != token:
                    return {"release_id": release_id, "disposition": "superseded_check"}
                previous = connection.execute(
                    "SELECT * FROM iso_candidates WHERE release_id=? AND fingerprint=?",
                    (release_id, fingerprint),
                ).fetchone()
                if previous and (
                    previous["sha256"] != image.sha256
                    or previous["filename"] != image.filename
                    or previous["declared_bytes"] != size
                    or previous["provenance"] != provenance
                ):
                    raise IntegrityError(
                        "Unchanged signed metadata yielded inconsistent candidate evidence"
                    )
                connection.execute(
                    "INSERT INTO iso_candidates (release_id,fingerprint,manifest,signature,signature_name,filename,point_version,sha256,"
                    "declared_bytes,source_url,manifest_url,signer_fingerprint,provenance,checked_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(release_id,fingerprint) DO UPDATE SET checked_at=excluded.checked_at,"
                    "source_url=excluded.source_url,manifest_url=excluded.manifest_url",
                    (
                        release_id,
                        fingerprint,
                        manifest,
                        signature,
                        signature_name,
                        image.filename,
                        image.point_version,
                        image.sha256,
                        size,
                        source_url,
                        manifest_url,
                        signer,
                        provenance,
                        stamp,
                    ),
                )
                connection.execute(
                    "UPDATE releases SET last_check=?,last_successful_check=?,consecutive_check_failures=0,provenance=?,"
                    "detected_at=CASE WHEN observed_fingerprint IS NULL OR observed_fingerprint!=? THEN ? ELSE detected_at END,"
                    "observed_fingerprint=? WHERE id=?",
                    (stamp, stamp, provenance, fingerprint, stamp, fingerprint, release_id),
                )
                running = connection.execute(
                    "SELECT * FROM jobs WHERE release_id=? AND state='running'", (release_id,)
                ).fetchone()
                if current["published_fingerprint"] == fingerprint and not running:
                    connection.execute(
                        "UPDATE jobs SET state='superseded',finished_at=? WHERE release_id=? AND state IN ('queued','retry_wait')",
                        (stamp, release_id),
                    )
                    connection.execute(
                        "UPDATE releases SET state='UP_TO_DATE',warning_code=NULL,resync_required=0,"
                        "pending_fingerprint=NULL,pending_provenance=NULL WHERE id=?",
                        (release_id,),
                    )
                    disposition = "unchanged"
                elif release_id in self.settings.enabled_transfers:
                    queued = Queue._enqueue(connection, release_id, fingerprint, provenance, stamp)
                    disposition = queued.disposition
                    active = connection.execute(
                        "SELECT state FROM jobs WHERE release_id=? AND fingerprint=?",
                        (release_id, fingerprint),
                    ).fetchone()
                    if not running and active:
                        state, warning = {
                            "queued": ("UPDATE_PENDING", None),
                            "retry_wait": ("RETRY_SCHEDULED", "retry_scheduled"),
                            "failed": ("FAILED", "synchronization_failed"),
                            "succeeded": ("unknown", "publication_unverified"),
                        }.get(active[0], ("UPDATE_PENDING", None))
                        connection.execute(
                            "UPDATE releases SET state=?,warning_code=? WHERE id=?",
                            (state, warning, release_id),
                        )
                else:
                    disposition = "discovered_only"
                    if not running:
                        connection.execute(
                            "UPDATE releases SET state='not_configured',warning_code='transfer_not_enabled' WHERE id=?",
                            (release_id,),
                        )
            return {
                "release_id": release_id,
                "fingerprint": fingerprint,
                "filename": image.filename,
                "point_version": image.point_version,
                "declared_bytes": size,
                "signer_fingerprint": signer,
                "provenance": provenance,
                "disposition": disposition,
                "job_id": queued.job_id if queued else None,
            }
        except Exception:
            with transaction(self.db_path) as connection:
                connection.execute(
                    "UPDATE releases SET last_check=?,consecutive_check_failures=consecutive_check_failures+1,"
                    "state=CASE WHEN state='CHECKING' THEN ? ELSE state END,warning_code='upstream_check_failed' "
                    "WHERE id=? AND discovery_token=?",
                    (
                        stamp,
                        "unknown" if release["state"] == "CHECKING" else release["state"],
                        release_id,
                        token,
                    ),
                )
            raise
