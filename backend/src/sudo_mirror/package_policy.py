"""Reviewed upstream lifecycle facts, separate from mirror availability."""

DEBIAN11_SUPPORT_ENDED_ON = "2026-08-31"
DEBIAN11_RETAINED_FROM = 1788220800  # 2026-09-01 00:00:00 UTC
SUPPORT_NOTICE = (
    "Debian 11 standard LTS ended on 2026-08-31; official security updates have stopped. "
    "Retained archive downloads do not imply ongoing security support."
)

# https://www.debian.org/News/2026/20260831
# Exact signed InRelease bytes reviewed against official HTTPS and the trusted
# Debian keyring on 2026-10-08. Unknown revisions require review, not an age bypass.
RETAINED_INRELEASE_SHA256 = {
    # https://deb.debian.org/debian/dists/bullseye-updates/InRelease
    "bullseye-updates": "e7c2ada1e773d679722b9ca1be52c8286213593273c6abaa718f608b9502a089",
    # https://security.debian.org/debian-security/dists/bullseye-security/InRelease
    "bullseye-security": "405ed3dd62cd1fb797b1f5340ccef3f14b32352e564ba65b4d68c29933660ff4",
}


def package_support(package_id: str, *, now: float) -> dict:
    retained = package_id == "debian-11-amd64" and now >= DEBIAN11_RETAINED_FROM
    return {
        "metadata_policy": "retained_archive" if retained else "standard",
        "security_support_ended_on": DEBIAN11_SUPPORT_ENDED_ON if retained else None,
        "support_notice": SUPPORT_NOTICE if retained else None,
    }
