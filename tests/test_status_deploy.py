from status_support import ROOT

from contextlib import contextmanager
import http.client
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time

import pytest

DOMAIN = "status.sudo.kevin.moe"
INSTALLER = ROOT / "deploy/install-status.sh"
INCLUDE = "Include /etc/ssh/sshd_config.d/*.conf"
# The cloud image's whole /etc/ssh/sshd_config, which has no Include line.
IMAGE_SSHD_CONFIG = "PermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\nUsePAM yes\n"


@contextmanager
def status_site(tmp_path, binary, template):
    listeners = [socket.socket(), socket.socket()]
    for listener in listeners:
        listener.bind(("127.0.0.1", 0))
    ports = [listener.getsockname()[1] for listener in listeners]
    for listener in listeners:
        listener.close()
    certificate, key = tmp_path / "certificate.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=" + DOMAIN,
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ],
        check=True,
        capture_output=True,
        timeout=20,
    )
    public = tmp_path / "state/public"
    (public / "fonts").mkdir(parents=True)
    (public / "index.html").write_text("<!doctype html><title>SUDO status</title>")
    (public / "status.json").write_text('{"format": 1}\n')
    (public / "fonts/inter-latin-wght-normal.woff2").write_bytes(b"font")
    (tmp_path / "state/status.sqlite3").write_text("private evidence")
    (public / "status.sqlite3").write_text("must never be served")
    acme = tmp_path / "acme/.well-known/acme-challenge"
    acme.mkdir(parents=True)
    (acme / "token").write_text("challenge")
    site = (ROOT / "deploy" / template).read_text()
    for original, replacement in {
        "/var/lib/sudo-status/public": str(public),
        "/var/lib/sudo-status-acme": str(tmp_path / "acme"),
        f"/etc/letsencrypt/live/{DOMAIN}/fullchain.pem": str(certificate),
        f"/etc/letsencrypt/live/{DOMAIN}/privkey.pem": str(key),
    }.items():
        site = site.replace(original, replacement)
    for original, replacement in zip((80, 443), ports, strict=True):
        site = site.replace(f"listen {original} ", f"listen 127.0.0.1:{replacement} ")
        site = site.replace(f"listen {original};", f"listen 127.0.0.1:{replacement};")
        site = "\n".join(
            line for line in site.splitlines() if f"listen [::]:{original}" not in line
        )
    temporary = "\n".join(
        f'{name}_temp_path "{tmp_path / name}";'
        for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    )
    config = tmp_path / "nginx.conf"
    config.write_text(
        f'daemon off; master_process off; pid "{tmp_path / "nginx.pid"}"; '
        f'error_log "{tmp_path / "nginx.log"}" notice; events {{ worker_connections 64; }} '
        "http { types { text/html html; application/json json; font/woff2 woff2; } "
        f"default_type application/octet-stream;\n{temporary}\n{site}\n}}"
    )
    process = subprocess.Popen(
        [binary, "-p", str(tmp_path) + "/", "-c", str(config)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10
        while True:
            assert process.poll() is None, (tmp_path / "nginx.log").read_text()
            try:
                with socket.create_connection(("127.0.0.1", ports[0]), timeout=0.2):
                    break
            except OSError:
                assert time.monotonic() < deadline
                time.sleep(0.05)
        yield ports
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGQUIT)
            process.wait(timeout=10)


def binary_or_skip():
    if sys.platform != "linux":
        pytest.skip("Real Nginx validation requires Linux")
    binary = os.environ.get("SUDO_TEST_NGINX")
    if not binary:
        pytest.skip("Set SUDO_TEST_NGINX for actual status site validation")
    return binary


def plain(port, path, *, host=DOMAIN):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    connection.request("GET", path, headers={"Host": host})
    response = connection.getresponse()
    result = response.status, dict(response.getheaders()), response.read()
    connection.close()
    return result


def test_status_site_serves_only_the_generated_page(tmp_path):
    binary = binary_or_skip()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    class Connection(http.client.HTTPSConnection):
        def connect(self):
            raw = socket.create_connection(("127.0.0.1", self.port), timeout=3)
            self.sock = context.wrap_socket(raw, server_hostname=DOMAIN)

    with status_site(tmp_path, binary, "status-nginx.conf") as (http_port, https_port):

        def request(path, method="GET", host=DOMAIN):
            connection = Connection(DOMAIN, https_port, timeout=3, context=context)
            connection.request(
                method, path, body="x" if method == "POST" else None, headers={"Host": host}
            )
            response = connection.getresponse()
            result = response.status, dict(response.getheaders()), response.read()
            connection.close()
            return result

        status, headers, body = request("/")
        assert status == 200 and b"SUDO status" in body
        assert "default-src 'none'" in headers["Content-Security-Policy"]
        assert headers["Cache-Control"] == "no-cache"
        assert headers["X-Content-Type-Options"] == "nosniff"
        status, headers, body = request("/status.json")
        assert status == 200 and headers["Content-Type"] == "application/json"
        assert request("/", method="HEAD")[0] == 200
        assert request("/", method="POST")[0] == 403
        assert request("/fonts/inter-latin-wght-normal.woff2")[0] == 200
        for path in (
            "/index.html",
            "/status.sqlite3",
            "/../status.sqlite3",
            "/fonts/",
            "/exports/",
        ):
            assert request(path)[0] in (400, 404)
        with pytest.raises(http.client.RemoteDisconnected):
            request("/", host="unknown.invalid")
        status, headers, _ = plain(http_port, "/anything?x=1")
        assert status == 308 and headers["Location"] == f"https://{DOMAIN}/anything?x=1"
        assert plain(http_port, "/.well-known/acme-challenge/token")[2] == b"challenge"
    assert not (tmp_path / "access.log").exists()


def test_bootstrap_site_answers_only_acme_challenges(tmp_path):
    binary = binary_or_skip()
    with status_site(tmp_path, binary, "status-nginx-bootstrap.conf") as (http_port, _):
        assert plain(http_port, "/.well-known/acme-challenge/token")[2] == b"challenge"
        assert plain(http_port, "/")[0] == 503
        with pytest.raises(http.client.RemoteDisconnected):
            plain(http_port, "/", host="unknown.invalid")


def test_systemd_unit_runs_the_installed_module_with_restart():
    unit = (ROOT / "deploy/status-collector.service").read_text()
    assert "Restart=always" in unit
    assert "-m sudo_status --db /var/lib/sudo-status/status.sqlite3 run" in unit
    assert "After=network-online.target time-sync.target" in unit
    assert "WorkingDirectory=/opt/sudo-status" in unit
    timer = (ROOT / "deploy/status-export.timer").read_text()
    assert "OnCalendar=*-*-* 00:10:00 UTC" in timer and "Persistent=true" in timer


def shell_function(name):
    match = re.search(rf"^{name}\(\) {{\n.*?^}}\n", INSTALLER.read_text(), re.M | re.S)
    assert match, name
    return match[0]


def without_heredocs(body):
    return re.sub(r"<<EOF\n.*?^EOF\n", "<<EOF\n", body, flags=re.M | re.S)


def bash_or_skip():
    if sys.platform != "linux":
        pytest.skip("Installer shell checks require Linux bash")
    return shutil.which("bash") or pytest.skip("bash is not installed")


def run_shell(command, *, env=None):
    text = INSTALLER.read_text()
    constants = re.search(r"^admin_port=.*?^rollback_seconds=\d+\n", text, re.M | re.S)[0]
    functions = "".join(shell_function(name) for name in ("ensure_include", "firewall_rules"))
    return subprocess.run(
        [bash_or_skip(), "-c", "set -Eeuo pipefail\n" + constants + functions + command],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
        env=env,
    ).stdout


def test_status_ssh_policy_is_key_only_on_the_administration_port():
    assert (ROOT / "deploy/status-sshd.conf").read_text().splitlines() == [
        "# Managed SUDO status host administration access",
        "Port 53808",
        "PubkeyAuthentication yes",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "AuthenticationMethods publickey",
        "PermitRootLogin prohibit-password",
        "MaxAuthTries 3",
        "LoginGraceTime 20",
        "AllowUsers root",
    ]
    text = INSTALLER.read_text()
    assert "\nadmin_port=53808\n" in text
    # 00- sorts before cloud-init's drop-in, and sshd keeps the first value it reads.
    assert "\nssh_dropin=/etc/ssh/sshd_config.d/00-sudo-status.conf\n" in text
    assert f"\ninclude_line='{INCLUDE}'\n" in text


def test_hardening_arms_the_rollback_before_changing_access():
    body = shell_function("harden_ssh_access")
    steps = without_heredocs(body)
    arm = steps.index("systemd-run ")
    for check in (
        "ssh-keygen -l -f /root/.ssh/authorized_keys",
        "systemctl is-active --quiet ssh.socket",
        '--value "$rollback_unit.timer"',
        "grep -Eqx 'IPV6=\"?yes\"?' /etc/default/ufw",
        'cp -p "$sshd_main" "$backup/sshd_config"',
        'cp -p "$ssh_dropin" "$backup/00-sudo-status.conf"',
        'cat >"$backup/rollback.sh"',
    ):
        assert steps.index(check) < arm, check
    for change in (
        "ensure_include",
        '"$policy" "$ssh_dropin"',
        "systemctl reload",
        "ufw --force",
        "ufw default",
        "ufw allow",
    ):
        assert change not in steps[:arm], change
    order = [
        steps.index(step)
        for step in (
            "systemd-run ",
            'ensure_include "$sshd_main"',
            'install -m 0600 -o root -g root "$policy" "$ssh_dropin"',
            "sshd -t\n",
            "check_ssh_policy\n",
            "systemctl reload ssh.service\n",
            "ufw --force reset",
            'ufw allow "$admin_port/tcp"',
            'ufw allow "$session_port/tcp"',
            "ufw --force enable\n",
        )
    ]
    assert order == sorted(order)
    assert '--on-active="${rollback_seconds}s"' in body
    assert "\nrollback_seconds=600\n" in INSTALLER.read_text()


def test_rollback_restores_both_ssh_files_and_disables_the_firewall():
    body = shell_function("harden_ssh_access")
    rollback = re.search(r'cat >"\$backup/rollback.sh" <<EOF\n(.*?)^EOF\n', body, re.M | re.S)[1]
    assert rollback.splitlines()[2:] == [
        "ufw --force disable",
        "cp -p $backup/sshd_config $sshd_main",
        "$restore_dropin",
        "sshd -t && systemctl reload ssh.service",
    ]
    # A drop-in that did not exist before hardening is removed again.
    assert 'restore_dropin="cp -p $backup/00-sudo-status.conf $ssh_dropin"' in body
    assert 'restore_dropin="rm -f $ssh_dropin"' in body


def test_confirmation_needs_the_new_port_before_closing_the_old_one():
    body = shell_function("confirm_ssh_access")
    order = [
        body.index(step)
        for step in (
            '[[ $session_port == "$admin_port" ]]',
            "check_ssh_policy\n",
            "Status: active",
            'systemctl stop "$rollback_unit.timer"',
            'ufw --force delete "${rule[@]}"',
            '[[ $(firewall_rules) == "$expected" ]]',
        )
    ]
    assert order == sorted(order)
    assert "\"allow $admin_port/tcp\" | 'allow 80/tcp' | 'allow 443/tcp') ;;" in body


def test_installer_parses_and_offers_both_ssh_steps():
    bash = bash_or_skip()
    subprocess.run([bash, "-n", str(INSTALLER)], check=True, timeout=20)
    usage = subprocess.run(
        [bash, str(INSTALLER), "--help"], check=True, capture_output=True, text=True, timeout=20
    ).stdout
    assert "--harden-ssh" in usage and "--confirm-ssh" in usage
    mixed = subprocess.run(
        [bash, str(INSTALLER), "--confirm-ssh", "--source", str(ROOT)],
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert mixed.returncode == 2


@pytest.mark.parametrize(
    ("original", "expected"),
    [
        (IMAGE_SSHD_CONFIG, f"{INCLUDE}\n{IMAGE_SSHD_CONFIG}"),
        (
            f"# Debian default\n\n{INCLUDE}\n\nKbdInteractiveAuthentication no\n",
            f"# Debian default\n\n{INCLUDE}\n\nKbdInteractiveAuthentication no\n",
        ),
        (
            f"PermitRootLogin yes\n{INCLUDE}\nUsePAM yes\n",
            f"{INCLUDE}\nPermitRootLogin yes\nUsePAM yes\n",
        ),
    ],
)
def test_include_becomes_the_first_sshd_directive(tmp_path, original, expected):
    config = tmp_path / "sshd_config"
    config.write_text(original)
    run_shell(f'ensure_include "{config}"')
    assert config.read_text() == expected
    assert not (tmp_path / "sshd_config.sudo-status").exists()


def test_firewall_rules_are_compared_without_comments(tmp_path):
    ufw = tmp_path / "ufw"
    ufw.write_text(
        "#!/bin/sh\n"
        "echo \"Added user rules (see 'ufw status' for running firewall):\"\n"
        "echo \"ufw allow 53808/tcp comment 'SUDO status administration SSH'\"\n"
        "echo \"ufw allow 80/tcp comment 'SUDO status page'\"\n"
        "echo 'ufw allow 443/tcp'\n"
        "echo \"ufw allow 22/tcp comment 'Current SSH session until --confirm-ssh'\"\n"
    )
    ufw.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "LC_ALL": "C"}
    assert run_shell("firewall_rules", env=env).splitlines() == [
        "allow 22/tcp",
        "allow 443/tcp",
        "allow 53808/tcp",
        "allow 80/tcp",
    ]
