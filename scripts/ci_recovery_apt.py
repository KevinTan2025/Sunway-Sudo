"""One isolated native Debian APT client for the guarded full-stack rehearsal."""

from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import subprocess
import time

import recovery_bundle as recovery

BASE = Path("/root/recovery-ci")
LOG = Path("/var/log/sudo-apt/apt-cacher.log")


def require(value, reason):
    if not value:
        raise recovery.RecoveryError(reason)


def package_metadata(raw):
    fields = dict(
        line.split(": ", 1)
        for line in raw.split("\n\n", 1)[0].splitlines()
        if ": " in line and not line.startswith(" ")
    )
    filename = PurePosixPath(fields["Filename"])
    require(
        not filename.is_absolute()
        and ".." not in filename.parts
        and re.fullmatch(
            r"pool/main/b/base-files/base-files_[A-Za-z0-9.+:~_-]+_amd64[.]deb", str(filename)
        )
        and re.fullmatch("[a-f0-9]{64}", fields["SHA256"])
        and 0 < int(fields["Size"]) <= 2 * 1024**2,
        "native_apt_package_metadata_invalid",
    )
    return fields


def log_delta(before, after):
    require(after[: len(before)] == before, "native_apt_log_window_changed")
    result = {
        "incoming_records": 0,
        "outgoing_records": 0,
        "incoming_bytes": 0,
        "outgoing_bytes": 0,
    }
    for line in after[len(before) :]:
        fields = line.split("|")
        require(
            len(fields) == 3
            and fields[0].isdigit()
            and fields[1] in ("I", "O", "E")
            and fields[2].isdigit(),
            "native_apt_log_format_invalid",
        )
        require(fields[1] != "E", "native_apt_cache_logged_error")
        if fields[1] in ("I", "O"):
            prefix = "incoming" if fields[1] == "I" else "outgoing"
            result[prefix + "_records"] += 1
            result[prefix + "_bytes"] += int(fields[2])
    return result


def validate():
    recovery.verify_host("ci-reduced", Path("/opt/sudo/current").resolve(strict=True).name)
    require(
        {
            item[4][0]
            for item in socket.getaddrinfo("dev.sudo.kevin.moe", 443, type=socket.SOCK_STREAM)
        }
        == {"127.0.0.1"},
        "native_apt_endpoint_not_private_guest",
    )
    work = BASE / "apt-client"
    require(not work.exists(), "native_apt_client_already_exists")
    for sub in ("etc", "state/lists/partial", "cache/archives/partial", "cold", "warm"):
        (work / sub).mkdir(parents=True)
    (work / "state/status").touch()
    credentials = json.loads((BASE / "auth.json").read_text())
    require(
        credentials["username"] == "kevin"
        and re.fullmatch(r"[A-Za-z0-9_-]{32,128}", credentials["password"]),
        "native_apt_test_credential_invalid",
    )
    auth = work / "etc/auth.conf"
    auth.write_text(
        "machine https://dev.sudo.kevin.moe login kevin password " + credentials["password"] + "\n"
    )
    auth.chmod(0o600)
    key = "/usr/share/keyrings/debian-archive-keyring.gpg"
    (work / "etc/sources.list").write_text(
        "\n".join(
            f"deb [arch=amd64 signed-by={key}] https://dev.sudo.kevin.moe/{route} {suite} main"
            for route, suite in (
                ("debian", "trixie"),
                ("debian", "trixie-updates"),
                ("debian-security", "trixie-security"),
            )
        )
        + "\n"
    )
    config = work / "etc/apt.conf"
    config.write_text(f'''
Dir::Etc::main "-";
Dir::Etc::parts "-";
Dir::Etc::sourcelist "{work}/etc/sources.list";
Dir::Etc::sourceparts "-";
Dir::Etc::trusted "-";
Dir::Etc::trustedparts "-";
Dir::Etc::netrc "{auth}";
Dir::Etc::netrcparts "-";
Dir::State "{work}/state";
Dir::State::status "{work}/state/status";
Dir::Cache "{work}/cache";
Dir::Log "{work}";
APT::Architecture "amd64";
APT::Architectures {{ "amd64"; }};
APT::Sandbox::User "root";
Acquire::Languages "none";
Acquire::Retries "1";
Acquire::https::Timeout "60";
Acquire::https::CaInfo "{BASE}/tls/ca.pem";
Acquire::https::Proxy::dev.sudo.kevin.moe "DIRECT";
Acquire::https::AllowRedirect "false";
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
Acquire::Check-Valid-Until "true";
Acquire::AllowInsecureRepositories "false";
Acquire::IndexTargets::deb::DEP-11::DefaultEnabled "false";
APT::Get::List-Cleanup "false";
''')
    environment = dict(os.environ, APT_CONFIG=str(config), LC_ALL="C")

    def execute(arguments, destination="cold"):
        result = subprocess.run(
            arguments, cwd=work / destination, env=environment, capture_output=True, timeout=600
        )
        require(result.returncode == 0, "native_apt_client_command_failed")
        return result.stdout.decode()

    execute(["apt-get", "--error-on=any", "update"])
    policy = execute(["apt-cache", "policy", "base-files"])
    version = next(
        line.split(":", 1)[1].strip()
        for line in policy.splitlines()
        if line.strip().startswith("Candidate:")
    )
    require(
        re.fullmatch(r"[A-Za-z0-9.+:~_-]+", version) is not None, "native_apt_candidate_invalid"
    )
    metadata = package_metadata(execute(["apt-cache", "show", "base-files=" + version]))
    cached = Path("/var/cache/sudoapt/cache/sudo-debian") / metadata["Filename"]
    require(not cached.exists(), "native_apt_cold_object_already_cached")
    before = LOG.read_text().splitlines()
    execute(["apt-get", "download", "base-files=" + version], "cold")
    time.sleep(1)
    after_cold = LOG.read_text().splitlines()
    execute(["apt-get", "download", "base-files=" + version], "warm")
    time.sleep(1)
    after_warm = LOG.read_text().splitlines()
    for name in ("cold", "warm"):
        files = list((work / name).glob("*.deb"))
        require(
            len(files) == 1 and files[0].stat().st_size == int(metadata["Size"]),
            "native_apt_payload_size_invalid",
        )
        require(
            sha256(files[0].read_bytes()).hexdigest() == metadata["SHA256"],
            "native_apt_index_checksum_mismatch",
        )
    require(
        cached.is_file() and sha256(cached.read_bytes()).hexdigest() == metadata["SHA256"],
        "native_apt_cache_file_checksum_mismatch",
    )
    cold, warm = log_delta(before, after_cold), log_delta(after_cold, after_warm)
    require(
        cold["incoming_records"] >= 1 and cold["outgoing_records"] >= 1,
        "native_apt_cold_transfer_not_observed",
    )
    require(
        warm["incoming_records"] == 0 and warm["outgoing_records"] >= 1,
        "native_apt_warm_reuse_not_observed",
    )
    recovery.atomic_write(work / "expected.json", json.dumps(metadata).encode())
    return {
        "distribution": "Debian",
        "suite": "trixie",
        "architecture": "amd64",
        "signed_indexes_and_valid_until_checked": True,
        "tls_peer_and_hostname_verified": True,
        "package": "base-files",
        "version": version,
        "bytes": int(metadata["Size"]),
        "sha256": metadata["SHA256"],
        "two_independent_client_downloads_verified": True,
        "cache_initially_absent_then_verified": True,
        "cold_acng_log_delta": cold,
        "warm_acng_log_delta": warm,
        "measurement_basis": "ACNG incoming/outgoing records for this isolated object; not a request hit ratio",
    }


def verify_cached():
    from ci_recovery_platform import request

    metadata = json.loads((BASE / "apt-client/expected.json").read_text())
    with request(
        "https://dev.sudo.kevin.moe/debian/" + metadata["Filename"], authenticated=True
    ) as response:
        content = response.read(2 * 1024**2 + 1)
        require(
            response.status == 200 and len(content) == int(metadata["Size"]),
            "native_apt_after_reboot_size_mismatch",
        )
        require(
            sha256(content).hexdigest() == metadata["SHA256"],
            "native_apt_after_reboot_checksum_mismatch",
        )
    return {
        "authenticated_https_download_after_reboot": True,
        "bytes": len(content),
        "signed_index_sha256_matches": True,
    }
