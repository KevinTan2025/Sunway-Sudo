"""Bounded ISO continuity evidence inside the already disposable recovery VM B.

This uses a separate database, synthetic signed content and loopback listeners.
It never changes the restored application database or fetches a distribution ISO.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from functools import partial
from hashlib import sha256
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event, Thread
import time
import urllib.error
import urllib.request

import recovery_bundle as recovery
from sudo_mirror.database import connect, initialize, transaction
from sudo_mirror.iso.config import IsoSettings
from sudo_mirror.iso.discovery import Discovery
from sudo_mirror.iso.publication import Publisher
from sudo_mirror.iso.worker import IsoWorker
from sudo_mirror.queue import LeaseLost, Queue

BASE = Path("/root/recovery-ci/iso-interruption")
DATABASE = BASE / "state.sqlite3"
RELEASE = "ubuntu-24.04-server-amd64"
FILENAME = "ubuntu-24.04.5-live-server-amd64.iso"
ORIGIN = "http://127.0.0.1:18088/"
HTTP = "http://127.0.0.1:18089"
UNITS = ("sudo-ci-iso-origin.service", "sudo-ci-iso-worker.service")
PYTHON = "/opt/sudo/current/.venv/bin/python"
SCRIPT = "/root/recovery-ci/source/scripts/ci_iso_interruption.py"


def require(value, reason):
    if not value:
        raise recovery.RecoveryError(reason)


def run(arguments, *, timeout=120, reason="iso_fixture_child_failed", **kwargs):
    result = subprocess.run(arguments, capture_output=True, timeout=timeout, **kwargs)
    require(result.returncode == 0, reason)
    return result.stdout


def settings():
    value = json.loads((BASE / "settings.json").read_text())
    for name in ("staging_root", "published_root", "lock_root"):
        value[name] = Path(value[name])
    value["keyrings"] = {name: Path(path) for name, path in value["keyrings"].items()}
    return IsoSettings(**value)


def sign(payload):
    source = BASE / "source"
    (source / FILENAME).write_bytes(payload)
    manifest = f"{sha256(payload).hexdigest()} *{FILENAME}\n".encode()
    (source / "SHA256SUMS").write_bytes(manifest)
    signature = run(
        [
            "/usr/bin/gpg",
            "--homedir",
            str(BASE / "signing"),
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--digest-algo",
            "SHA256",
            "--output",
            "-",
            "--detach-sign",
        ],
        input=manifest,
    )
    (source / "SHA256SUMS.gpg").write_bytes(signature)


def origin():
    class Handler(SimpleHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == "/" + FILENAME and not (BASE / "fast").exists():
                data = (BASE / "source" / FILENAME).read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    for offset in range(0, len(data), 1024):
                        self.wfile.write(data[offset : offset + 1024])
                        self.wfile.flush()
                        time.sleep(0.1)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            super().do_GET()

    ThreadingHTTPServer(
        ("127.0.0.1", 18088), partial(Handler, directory=str(BASE / "source"))
    ).serve_forever()


def wait_origin():
    for _ in range(60):
        try:
            with urllib.request.urlopen(ORIGIN + "SHA256SUMS", timeout=2) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError):
            time.sleep(1)
    raise recovery.RecoveryError("iso_fixture_origin_not_ready")


def start():
    require(not BASE.exists(), "iso_fixture_already_exists")
    BASE.mkdir(mode=0o700)
    (BASE / "signing").mkdir(mode=0o700)
    (BASE / "source").mkdir(mode=0o700)
    # Signed Debian package and the same SHA256-pinned executor used by Linux CI.
    environment = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    # Debian's minimal gpg package does not depend on the secret-key agent.
    run(
        ["apt-get", "install", "-y", "--no-install-recommends", "gpg", "gpg-agent"],
        timeout=900,
        reason="iso_fixture_signing_package_failed",
        env=environment,
    )
    run(["apt-get", "clean"])
    require(os.access("/usr/bin/gpg-agent", os.X_OK), "iso_fixture_agent_missing")
    run(
        [
            sys.executable,
            "/root/recovery-ci/source/scripts/prepare_tunasync_test.py",
            "--output",
            str(BASE / "tunasync"),
        ],
        timeout=120,
        reason="iso_fixture_executor_install_failed",
    )
    run(
        [
            "/usr/bin/gpg",
            "--homedir",
            str(BASE / "signing"),
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-generate-key",
            "SUDO isolated CI <fixture@invalid>",
            "ed25519",
            "sign",
            "0",
        ],
        reason="iso_fixture_key_generation_failed",
    )
    listing = run(
        ["/usr/bin/gpg", "--homedir", str(BASE / "signing"), "--with-colons", "--list-keys"]
    ).decode()
    fingerprint = next(
        line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:")
    )
    keyring = BASE / "keyring.gpg"
    keyring.write_bytes(
        run(["/usr/bin/gpg", "--homedir", str(BASE / "signing"), "--export", fingerprint])
    )
    value = IsoSettings(
        staging_root=BASE / "staging",
        published_root=BASE / "published",
        lock_root=BASE / "locks",
        keyrings={"Ubuntu": keyring, "Debian": keyring},
        fingerprints={"Ubuntu": (fingerprint,), "Debian": (fingerprint,)},
        public_base_url="https://mirror.invalid",
        fixture=True,
        fixture_sources={RELEASE: ORIGIN},
        enabled_transfers=(RELEASE,),
        tunasync_binary=str(BASE / "tunasync"),
        min_free_bytes=0,
        max_iso_bytes=2 * 1024**2,
        max_staging_bytes=4 * 1024**2,
        max_published_bytes=8 * 1024**2,
        heartbeat_seconds=2,
        lease_seconds=15,
        timeout_seconds=300,
    )
    (BASE / "settings.json").write_text(json.dumps(asdict(value), default=str))
    payload = b"A" * 1024**2
    sign(payload)
    initialize(DATABASE)
    for name, operation in zip(UNITS, ("origin", "worker")):
        kind = "simple" if operation == "origin" else "oneshot"
        Path("/etc/systemd/system", name).write_text(
            "[Unit]\nDescription=Disposable isolated ISO continuity fixture\n"
            f"[Service]\nType={kind}\nUMask=0077\nTimeoutStartSec=600\n"
            f"ExecStart={PYTHON} {SCRIPT} {operation}\n"
        )
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "start", UNITS[0]])
    wait_origin()
    Discovery(DATABASE, value).check(RELEASE)
    run(["systemctl", "start", "--no-block", UNITS[1]])
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        partials = list(value.staging_root.glob("*/content/*.iso"))
        if partials and 8192 <= partials[0].stat().st_size < len(payload):
            with connect(DATABASE) as connection:
                job = dict(
                    connection.execute("SELECT * FROM jobs WHERE state='running'").fetchone()
                )
                connection.execute("PRAGMA wal_checkpoint(FULL)")
            expected = {
                "job_id": job["id"],
                "lease_token": job["lease_token"],
                "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "partial_bytes": partials[0].stat().st_size,
                "sha256": sha256(payload).hexdigest(),
                "bytes": len(payload),
            }
            recovery.atomic_write(BASE / "expected.json", json.dumps(expected).encode())
            require(
                not (Publisher(DATABASE, value).release_root(RELEASE) / "current").exists(),
                "partial_fixture_was_published",
            )
            # Flush the control state before the host kills QEMU; the real transfer remains active.
            os.sync()
            return {
                "active_transfer": True,
                "partial_bytes": expected["partial_bytes"],
                "total_bytes": len(payload),
                "public_generation_absent": True,
                "independent_fixture_database": True,
                "control_state_checkpointed": True,
            }
        time.sleep(0.2)
    raise recovery.RecoveryError("iso_fixture_transfer_not_observed")


def published_path(value):
    with connect(DATABASE, readonly=True) as connection:
        row = connection.execute(
            "SELECT download_url FROM releases WHERE id=?", (RELEASE,)
        ).fetchone()
    require(row[0] is not None, "iso_fixture_url_missing")
    return row[0].removeprefix("https://mirror.invalid")


def nginx_configuration(value, old_path):
    access_log = BASE / "nginx-completion.log"
    return f'''user root;
pid {BASE}/nginx.pid;
error_log {BASE}/nginx-error.log warn;
events {{ worker_connections 32; }}
http {{
 log_format continuity '$msec $request_method $status $body_bytes_sent $uri';
 access_log {access_log} continuity;
 # Immutable generation URLs exceed the default cache-line-sized map bucket.
 map_hash_bucket_size 512;
 map $uri $fixture_rate {{ default 0; "{old_path}" 8k; }}
 server {{ listen 127.0.0.1:18089;
 location ~ "^/iso/fixtures/(?<release>ubuntu-24[.]04-server-amd64)/versions/(?<revision>[a-f0-9]{{64}}-[a-f0-9]{{12}})/(?<filename>[A-Za-z0-9][A-Za-z0-9._-]*[.]iso|SHA256SUMS|SHA256SUMS[.]gpg)$" {{
  alias {value.published_root}/fixtures/$release/versions/$revision/$filename;
  disable_symlinks on; autoindex off; limit_rate $fixture_rate;
 }}
 location / {{ return 404; }}
}} }}
'''


def check_nginx_configuration(config):
    result = subprocess.run(
        ["/usr/sbin/nginx", "-t", "-c", str(config)], capture_output=True, timeout=30
    )
    if result.returncode:
        # Expose fixed diagnostic categories only; never raw command output or paths.
        stderr = result.stderr[:65536].lower()
        for token, reason in (
            (b"map_hash_bucket_size", "map_bucket_too_small"),
            (b"unknown directive", "unknown_directive"),
            (b"pcre2_compile", "invalid_regex"),
            (b"pcre_compile", "invalid_regex"),
            (b"permission denied", "permission_denied"),
            (b"no such file or directory", "missing_path"),
        ):
            if token in stderr:
                raise recovery.RecoveryError("iso_http_nginx_" + reason)
        raise recovery.RecoveryError("iso_http_nginx_configuration_invalid")


def concurrent_http(value, original):
    old_path = published_path(value)
    access_log = BASE / "nginx-completion.log"
    config = BASE / "nginx.conf"
    config.write_text(nginx_configuration(value, old_path))
    check_nginx_configuration(config)
    process = subprocess.Popen(
        ["/usr/sbin/nginx", "-c", str(config), "-g", "daemon off;"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    started, release_reader = Event(), Event()
    outcome = {}
    old_url = HTTP + old_path

    def reader():
        try:
            with urllib.request.urlopen(old_url, timeout=180) as response:
                first = response.read(4096)
                started.set()
                require(release_reader.wait(300), "iso_http_publication_timeout")
                data = first + response.read()
                outcome["sha256"] = sha256(data).hexdigest()
                outcome["bytes"] = len(data)
        except Exception:
            outcome["error"] = True
            started.set()

    thread = Thread(target=reader, daemon=True)
    try:
        for _ in range(50):
            require(process.poll() is None, "iso_http_nginx_exited")
            try:
                with urllib.request.urlopen(HTTP + "/staging/private.iso", timeout=1):
                    raise recovery.RecoveryError("iso_http_staging_visible")
            except urllib.error.HTTPError as error:
                require(error.code == 404, "iso_http_staging_visible")
                break
            except urllib.error.URLError:
                time.sleep(0.1)
        else:
            raise recovery.RecoveryError("iso_http_nginx_not_ready")
        thread.start()
        require(started.wait(30) and not outcome.get("error"), "iso_http_old_reader_failed")
        new_payload = b"B" * original["bytes"]
        sign(new_payload)
        Discovery(DATABASE, value).check(RELEASE)
        require(
            IsoWorker(DATABASE, value).once()["status"] == "published",
            "iso_http_new_publication_failed",
        )
        publication_completed_at = time.time()
        new_url = HTTP + published_path(value)
        require(new_url != old_url, "iso_http_generation_url_reused")
        release_reader.set()
        thread.join(timeout=240)
        require(
            not thread.is_alive()
            and outcome == {"sha256": original["sha256"], "bytes": original["bytes"]},
            "iso_http_old_generation_corrupted",
        )
        with urllib.request.urlopen(new_url, timeout=60) as response:
            require(
                sha256(response.read()).hexdigest() == sha256(new_payload).hexdigest(),
                "iso_http_new_generation_corrupted",
            )
        # A blocked client alone does not prove the server was still sending.
        # Nginx's anonymous completion record must finish after the new commit.
        old_completed_at = None
        deadline = time.monotonic() + 5
        while old_completed_at is None and time.monotonic() < deadline:
            for line in access_log.read_text().splitlines():
                parts = line.split()
                if len(parts) == 5 and parts[1:3] == ["GET", "200"] and parts[4] == old_path:
                    require(int(parts[3]) == original["bytes"], "iso_http_server_byte_count_wrong")
                    old_completed_at = float(parts[0])
            if old_completed_at is None:
                time.sleep(0.1)
        require(
            old_completed_at is not None and old_completed_at >= publication_completed_at,
            "iso_http_no_server_side_overlap",
        )
        return {
            "old_stream_complete_during_new_publication": True,
            "new_generation_sha256_valid": True,
            "immutable_urls_distinct": True,
            "staging_http_status": 404,
            "listener_scope": "loopback_only",
            "old_server_completed_at": old_completed_at,
            "new_publication_completed_at": publication_completed_at,
            "server_overlap_seconds": round(old_completed_at - publication_completed_at, 3),
        }
    finally:
        release_reader.set()
        if thread.is_alive():
            thread.join(timeout=5)
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def finish():
    expected = json.loads((BASE / "expected.json").read_text())
    value = settings()
    require(
        Path("/proc/sys/kernel/random/boot_id").read_text().strip() != expected["boot_id"],
        "iso_fixture_boot_unchanged",
    )
    require(not recovery.unit_states(UNITS)[UNITS[1]], "iso_fixture_worker_restarted_automatically")
    require(
        not (Publisher(DATABASE, value).release_root(RELEASE) / "current").exists(),
        "iso_fixture_partial_published_after_boot",
    )
    deadline = time.monotonic() + 45
    while Queue(DATABASE).recover_expired() != 1:
        require(time.monotonic() < deadline, "iso_fixture_lease_did_not_expire")
        time.sleep(1)
    try:
        Queue(DATABASE).heartbeat(expected["job_id"], expected["lease_token"])
    except LeaseLost:
        pass
    else:
        raise recovery.RecoveryError("iso_fixture_old_lease_accepted")
    # Only this synthetic DB's scheduler clock is advanced; production backoff is unchanged.
    with transaction(DATABASE) as connection:
        connection.execute("UPDATE jobs SET available_at=0 WHERE state='retry_wait'")
    (BASE / "fast").touch()
    run(["systemctl", "start", UNITS[0]])
    wait_origin()
    try:
        run(["systemctl", "start", UNITS[1]], timeout=600)
        result = json.loads((BASE / "worker-result.json").read_text())
        require(result["status"] == "published", "iso_fixture_retry_did_not_publish")
        target = Publisher(DATABASE, value).release_root(RELEASE) / "current" / FILENAME
        require(
            sha256(target.read_bytes()).hexdigest() == expected["sha256"],
            "iso_fixture_retry_hash_failed",
        )
        require(
            not any(value.staging_root.glob("*/content/*.iso")), "iso_fixture_partial_not_cleaned"
        )
        with connect(DATABASE, readonly=True) as connection:
            row = connection.execute(
                "SELECT state,attempts FROM jobs WHERE id=?", (expected["job_id"],)
            ).fetchone()
        require(tuple(row) == ("succeeded", 2), "iso_fixture_retry_count_wrong")
        http = concurrent_http(value, expected)
        return {
            "boot_changed": True,
            "expired_lease_recovered": True,
            "old_lease_rejected": True,
            "retry_published_with_verified_hash": True,
            "attempts": 2,
            "partial_content_cleaned": True,
            "fixture_retry_due_time_advanced": True,
            "concurrent_http": http,
        }
    finally:
        run(["systemctl", "stop", *UNITS])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("start", "finish", "origin", "worker"))
    arguments = parser.parse_args()
    os.umask(0o077)
    try:
        recovery.verify_host("ci-reduced", Path("/opt/sudo/current").resolve(strict=True).name)
        require(
            BASE.parent == Path("/root/recovery-ci") and not BASE.is_symlink(),
            "iso_fixture_path_invalid",
        )
        if arguments.operation == "origin":
            origin()
            return 0
        if arguments.operation == "worker":
            result = IsoWorker(DATABASE, settings()).once()
            recovery.atomic_write(BASE / "worker-result.json", json.dumps(result).encode())
        else:
            result = start() if arguments.operation == "start" else finish()
        print(
            json.dumps(
                {
                    "operation": arguments.operation,
                    "result": "ok",
                    "profile": "ci-reduced",
                    "provenance": "fixture",
                    **result,
                },
                sort_keys=True,
            )
        )
        return 0
    except Exception as error:
        reason = (
            str(error)
            if isinstance(error, recovery.RecoveryError)
            else "iso_fixture_validation_failed"
        )
        print(json.dumps({"operation": arguments.operation, "result": "failed", "reason": reason}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
