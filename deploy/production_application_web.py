"""Activate the reviewed production app site or restore the maintenance gate."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import stat
import subprocess
import urllib.request

import production_web as web
import runtime_profile


SOURCE = Path(__file__).parent
TEMPLATE = SOURCE / "nginx-production-application.conf"
INCLUDES = {
    "etc/nginx/conf.d/sudo-apt.conf": "apt-nginx-http.conf",
    "etc/nginx/snippets/sudo-apt-proxy.conf": "apt-nginx-proxy.conf",
    "etc/nginx/sudo-routes/apt.conf": "apt-nginx-server.conf",
    "etc/nginx/sudo-routes/iso.conf": "iso-nginx.conf",
}


def root_ancestors(directory: Path) -> None:
    for parent in reversed((directory, *directory.parents)):
        if parent == web.ROOT or parent.is_relative_to(web.ROOT):
            runtime_profile.root_directory(parent)


def application_ready(commit: str) -> None:
    import grp
    import pwd

    runtime_profile.managed_release(commit)
    root_ancestors(web.ROOT / "etc/sudo-mirror")
    environment = runtime_profile.root_file(web.ROOT / "etc/sudo-mirror/app.env").decode()
    entries = {}
    for line in environment.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if "=" not in line:
            raise web.WebError("invalid_application_environment")
        key, value = line.split("=", 1)
        if key in entries:
            raise web.WebError("duplicate_application_environment")
        entries[key] = value
    for key, expected in {
        "SUDO_ENVIRONMENT": "production",
        "SUDO_PUBLIC_BASE_URL": "https://sudo.kevin.moe",
        "SUDO_TRUST_PROXY_AUTH": "1",
        "SUDO_DB_PATH": "/var/lib/sudo-mirror/state.sqlite3",
    }.items():
        if entries.get(key) != expected:
            raise web.WebError("production_application_environment_required")
    auth = web.ROOT / "etc/nginx/sudo-production.htpasswd"
    root_ancestors(auth.parent)
    metadata = auth.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != web.ROOT_UID
        or metadata.st_gid != grp.getgrnam("www-data").gr_gid
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o640
    ):
        raise web.WebError("unsafe_operator_auth_file")
    credentials = runtime_profile.root_file(auth).decode()
    if not re.fullmatch(r"kevin:\$[^\s:]{20,500}\n?", credentials):
        raise web.WebError("production_operator_hash_required")
    for target, source in INCLUDES.items():
        path = web.ROOT / target
        web.ancestors(path.parent)
        if web.read_file(path) != (SOURCE / source).read_bytes():
            raise web.WebError("application_nginx_include_mismatch:" + source)
    log = web.ROOT / "var/log/sudo-production/access.log"
    root_ancestors(log.parent)
    metadata = log.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid not in (web.ROOT_UID, pwd.getpwnam("www-data").pw_uid)
        or metadata.st_gid != grp.getgrnam("adm").gr_gid
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o640
    ):
        raise web.WebError("unsafe_production_access_log")
    web.run(["systemctl", "is-active", "--quiet", "sudo-api.service"])
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for endpoint in ("/readyz", "/api/v1/version"):
        with opener.open("http://127.0.0.1:8000" + endpoint, timeout=5) as response:
            content = response.read(16385)
            if response.status != 200 or len(content) > 16384:
                raise web.WebError("application_readiness_failed")
        value = runtime_profile.unique_json(content.decode())
        if not isinstance(value, dict):
            raise web.WebError("application_readiness_failed")
        if endpoint == "/readyz" and value != {"status": "ready"}:
            raise web.WebError("application_readiness_failed")
        if endpoint == "/api/v1/version" and (
            value.get("environment") != "production" or value.get("commit") != commit
        ):
            raise web.WebError("production_running_release_mismatch")


def apply(stage: str, commit: str | None = None) -> dict:
    if stage not in ("activate", "maintenance"):
        raise web.WebError("unsupported_application_stage")
    runtime_profile.validate_platform()
    runtime_profile.mirror_identity()
    app = TEMPLATE.read_text().encode()
    maintenance = web.configurations()[1]
    site = web.ROOT / "etc/nginx/sites-available/sudo-production"
    link = web.ROOT / "etc/nginx/sites-enabled/sudo-production"
    state = web.ROOT / "var/lib/sudo-production"
    for directory in (site.parent, link.parent, state):
        web.ancestors(directory)
    if web.read_file(state / ".managed", private=True) != web.MARKER:
        raise web.WebError("production_foundation_required")
    web.certificate()
    if stage == "activate":
        if not commit or not re.fullmatch(r"[a-f0-9]{40}", commit):
            raise web.WebError("full_commit_required")
        application_ready(commit)
    with web.exclusive(state):
        previous, linked = web.inspect_site(site, link, (maintenance, app))
        if previous is None or not linked:
            raise web.WebError("production_foundation_required")
        web.run(["nginx", "-t"])
        web.run(["systemctl", "is-active", "--quiet", "nginx"])
        desired = app if stage == "activate" else maintenance
        if previous == desired:
            return {"result": "unchanged", "stage": stage, "commit": commit}
        attempted_reload = False
        try:
            web.atomic_write(site, desired)
            web.run(["nginx", "-t"])
            attempted_reload = True
            web.run(["systemctl", "reload", "nginx"])
        except (OSError, web.WebError, subprocess.SubprocessError) as error:
            try:
                web.atomic_write(site, previous)
                web.run(["nginx", "-t"])
                if attempted_reload:
                    web.run(["systemctl", "reload", "nginx"])
            except (OSError, web.WebError, subprocess.SubprocessError) as rollback_error:
                raise web.WebError("application_web_rollback_failed") from rollback_error
            raise web.WebError("application_web_activation_failed_restored") from error
    return {"result": "changed", "stage": stage, "commit": commit}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("activate", "maintenance"))
    parser.add_argument("--commit")
    arguments = parser.parse_args()
    try:
        result = apply(arguments.stage, arguments.commit)
    except (
        OSError,
        ValueError,
        web.WebError,
        runtime_profile.ProfileError,
        subprocess.SubprocessError,
    ) as error:
        reason = (
            str(error)
            if isinstance(error, (web.WebError, runtime_profile.ProfileError))
            else "application_web_preflight_failed"
        )
        print(json.dumps({"result": "refused", "reason": reason}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
