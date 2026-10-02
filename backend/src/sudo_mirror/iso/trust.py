from pathlib import Path
import subprocess
import tempfile


class IntegrityError(RuntimeError):
    pass


def verify_signature(
    manifest: bytes,
    signature: bytes,
    *,
    keyring: Path,
    allowed_fingerprints: tuple[str, ...],
    gpgv_binary: str,
) -> str:
    if not keyring.is_file() or keyring.is_symlink():
        raise IntegrityError("The configured distribution keyring is unavailable")
    with tempfile.TemporaryDirectory(prefix="sudo-signature-") as temporary:
        directory = Path(temporary)
        manifest_path, signature_path = directory / "SHA256SUMS", directory / "signature"
        manifest_path.write_bytes(manifest)
        signature_path.write_bytes(signature)
        (directory / "trusted-keyring.gpg").write_bytes(keyring.read_bytes())
        result = subprocess.run(
            [
                gpgv_binary,
                "--homedir",
                ".",
                "--status-fd",
                "1",
                "--keyring",
                "./trusted-keyring.gpg",
                "signature",
                "SHA256SUMS",
            ],
            cwd=directory,
            capture_output=True,
            timeout=30,
            check=False,
        )
    status = result.stdout.decode("ascii", errors="replace").splitlines()
    rejected = ("BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY", "FAILURE")
    if result.returncode != 0 or any(
        line.startswith(f"[GNUPG:] {marker} ") for marker in rejected for line in status
    ):
        raise IntegrityError("The checksum manifest signature is invalid or untrusted")
    for line in status:
        parts = line.split()
        if len(parts) >= 11 and parts[:2] == ["[GNUPG:]", "VALIDSIG"]:
            primary = parts[11] if len(parts) >= 12 else parts[2]
            if primary in allowed_fingerprints and parts[9] in ("8", "9", "10", "11"):
                return primary
    raise IntegrityError("No approved distribution signing fingerprint verified the manifest")
