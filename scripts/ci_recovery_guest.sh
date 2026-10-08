#!/usr/bin/env bash
# Disposable QEMU guest setup only. Does not relax any development-host guard.
set -Eeuo pipefail
ci_phase=guest_preflight
trap 'ci_exit=$?; printf "SUDO_CI_DIAGNOSTIC phase=%s line=%s exit=%s\n" "$ci_phase" "$LINENO" "$ci_exit" >&2' ERR
umask 077
operation=${1:?operation required}
commit=${2:?full commit required}
[[ $EUID -eq 0 && $commit =~ ^[0-9a-f]{40}$ ]]
source /etc/os-release
[[ $ID == debian && $VERSION_ID == 13 ]]
[[ $(cat /proc/1/comm) == systemd ]]
case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) exit 2;; esac
base=/root/recovery-ci
source_dir=$base/source
[[ -f $source_dir/scripts/recovery_bundle.py && -f $base/release.tar.gz ]]
case $operation in
    setup|prepare-restore|activate|management-fixture|management-activate|management-check) ;;
    *) exit 2;;
esac

if [[ $operation == management-* ]]; then
    ci_phase=${operation//-/_}
    # Only the independently marked QEMU profile may install this NAT-scoped policy.
    # Real development activation still requires its live WireGuard SSH handshake.
    python3 - "$operation" "$commit" "$source_dir" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

def management_failure(error):
    # Fixed enums only: command arguments, raw stderr and key material stay private.
    reasons = {
        'trusted_qemu_ssh_required', 'management_fixture_already_exists',
        'restored_management_policy_changed', 'management_service_not_enabled',
        'management_service_not_active', 'management_listen_port_changed',
        'management_peers_changed', 'management_peer_scope_changed',
        'management_server_identity_changed', 'management_interface_changed',
        'management_address_changed', 'management_secret_readable_by_application_or_deploy',
        'invalid_wireguard_key', 'unexpected_management_config',
        'unsafe_management_directory', 'unsafe_management_file',
        'management_file_changed', 'management_command_failed',
        'unexpected_effective_ssh_users',
    }
    error_types = {
        'AssertionError', 'ManagementError', 'ProfileError', 'OSError',
        'FileNotFoundError', 'PermissionError', 'TimeoutExpired', 'ValueError',
        'KeyError', 'TypeError', 'SystemExit', 'KeyboardInterrupt',
    }
    reason = error.args[0] if len(error.args) == 1 else None
    result = {
        'result': 'failed',
        'reason': reason if isinstance(reason, str) and reason in reasons else 'management_validation_failed',
        'error_type': type(error).__name__ if type(error).__name__ in error_types else 'Exception',
    }
    trace = error.__traceback__
    while trace is not None:
        if trace.tb_frame.f_code.co_filename == '<stdin>' and 1 <= trace.tb_lineno <= 10000:
            result['script_line'] = trace.tb_lineno
        trace = trace.tb_next
    return result


def main():
    operation, commit, source = sys.argv[1:]
    sys.path.insert(0, str(Path(source) / 'deploy'))
    import management_vpn as management
    from runtime_profile import validate_profile

    validate_profile('ci-reduced', commit)
    connection = os.environ.get('SSH_CONNECTION', '').split()
    assert len(connection) == 4 and connection[0] == '10.0.2.2' and connection[3] == '22', 'trusted_qemu_ssh_required'
    unit = 'wg-quick@' + management.INTERFACE + '.service'
    policy = management.ssh_policy('ci-reduced')
    if operation == 'management-fixture':
        for path in (management.CONFIG, management.SSH_POLICY):
            assert not path.exists() and not path.is_symlink(), 'management_fixture_already_exists'
        management.directory(management.CONFIG.parent)
        management.directory(management.SSH_POLICY.parent)
        private = management.key(management.run(['/usr/bin/wg', 'genkey']))
        # A fresh disposable peer is sufficient to verify service/configuration recovery.
        # No client key or real development credential enters this guest or its report.
        peer_private = management.key(management.run(['/usr/bin/wg', 'genkey']))
        peer = management.key(management.run(['/usr/bin/wg', 'pubkey'], input=peer_private + '\n'))
        management.write(management.CONFIG, management.server_config(private, peer), 0o600)
        management.write(management.SSH_POLICY, policy, 0o600)

    config = management.read_private(management.CONFIG)
    private, peer = management.validate_config(config)
    assert management.read_private(management.SSH_POLICY) == policy, 'restored_management_policy_changed'
    if operation != 'management-check':
        management.run(['modprobe', 'wireguard'])
        management.run(['systemctl', 'enable', '--now', unit])
        management.run(['/usr/sbin/sshd', '-t'])
        management.run(['systemctl', 'reload', 'ssh.service'])

    assert management.run(['systemctl', 'is-enabled', unit]) == 'enabled', 'management_service_not_enabled'
    assert management.run(['systemctl', 'is-active', unit]) == 'active', 'management_service_not_active'
    assert management.run(['/usr/bin/wg', 'show', management.INTERFACE, 'listen-port']) == str(management.PORT), 'management_listen_port_changed'
    assert management.run(['/usr/bin/wg', 'show', management.INTERFACE, 'peers']).splitlines() == [peer], 'management_peers_changed'
    assert management.run(['/usr/bin/wg', 'show', management.INTERFACE, 'allowed-ips']).split() == [peer, management.CLIENT + '/32'], 'management_peer_scope_changed'
    public = management.run(['/usr/bin/wg', 'pubkey'], input=private + '\n')
    assert management.run(['/usr/bin/wg', 'show', management.INTERFACE, 'public-key']) == public, 'management_server_identity_changed'
    interfaces = json.loads(management.run(['ip', '-j', 'address', 'show', 'dev', management.INTERFACE]))
    assert len(interfaces) == 1 and interfaces[0]['mtu'] == 1420, 'management_interface_changed'
    ipv4 = [(item['local'], item['prefixlen']) for item in interfaces[0]['addr_info'] if item['family'] == 'inet']
    assert ipv4 == [(management.SERVER, 30)], 'management_address_changed'
    expected_users = ('root@10.0.2.2/32', 'sudo-dev@10.0.2.2/32', 'sudo-deploy')
    for user in ('root', 'sudo-dev', 'sudo-deploy'):
        effective = management.run(['/usr/sbin/sshd', '-T', '-C', f'user={user},addr=10.0.2.2,host=ci-control,laddr=10.0.2.15,lport=22'])
        management.validate_ssh_users(effective, allowed=expected_users)
    for user in ('sudo-app', 'sudo-deploy'):
        for path in (management.CONFIG, management.SSH_POLICY):
            result = subprocess.run(['runuser', '-u', user, '--', 'test', '-r', str(path)], capture_output=True, timeout=15)
            assert result.returncode == 1, 'management_secret_readable_by_application_or_deploy'

    print(json.dumps({
        'result': 'passed', 'profile': 'ci-reduced', 'operation': operation,
        'wireguard_enabled_and_active': True, 'peer_scope': management.CLIENT + '/32',
        'ssh_control_source': '10.0.2.2/32', 'root_owned_private_files': True,
        'application_and_deploy_read_denied': True,
        'configuration_sha256': hashlib.sha256(config.encode()).hexdigest(),
        'ssh_policy_sha256': hashlib.sha256(policy.encode()).hexdigest(),
    }, sort_keys=True))


try:
    main()
except BaseException as error:
    print(json.dumps(management_failure(error), sort_keys=True))
    raise SystemExit(1) from None

PY
    exit 0
fi

if [[ $operation == setup ]]; then
    ci_phase=fresh_guest_check
    [[ ! -e /opt/sudo/current && ! -e /var/lib/sudo-mirror/state.sqlite3 ]]
    # Every mutation below is in a newly created, explicitly marked QEMU guest.
    printf '%s\n' '{"profile":"ci-reduced","format":1}' > /run/sudo-recovery-ci.json
    chmod 0600 /run/sudo-recovery-ci.json
    python3 - <<'PY'
import shutil
if shutil.disk_usage('/').free < 16 * 1024**3:
    raise SystemExit('The fresh full-stack CI guest needs at least 16 GiB free before package installation.')
PY
    export DEBIAN_FRONTEND=noninteractive
    ci_phase=package_install
    systemctl mask nginx.service apt-cacher-ng.service
    apt-get update -qq
    apt-get install -y --no-install-recommends python3-venv nginx apache2-utils age \
        curl openssl gpg gpg-agent gpgv logrotate sudo e2fsprogs util-linux ca-certificates \
        apt-cacher-ng debian-keyring ubuntu-keyring wireguard-tools rsync acl
    apt-get clean
    ci_phase=temporary_authentication
    python3 - <<'PY'
import json,subprocess
from pathlib import Path
data=json.loads(Path('/root/recovery-ci/auth.json').read_text())
assert data['username']=='kevin' and len(data['password'])>=32
subprocess.run(['htpasswd','-i','-B','-c','/etc/nginx/sudo-development.htpasswd','kevin'],
               input=(data['password']+'\n').encode(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
PY
    chown root:www-data /etc/nginx/sudo-development.htpasswd
    chmod 0640 /etc/nginx/sudo-development.htpasswd
    # Reuse the real account/directory bootstrap; its public key is disposable.
    ssh-keygen -q -t ed25519 -N '' -f "$base/admin-key"
    ci_phase=account_bootstrap
    bash "$source_dir/deploy/bootstrap-development.sh" --profile ci-reduced --admin-public-key "$base/admin-key.pub"
    ci_phase=application_accounts
    getent group sudo-publish >/dev/null || groupadd --system sudo-publish
    usermod -aG sudo-publish sudo-app
    install -d -o root -g sudo-code -m 0710 /var/lib/sudo-deploy
    ci_phase=application_configuration
    install -m 0640 -o root -g sudo-app "$source_dir/deploy/app.env.example" /etc/sudo-mirror/app.env
    for name in sudo-api sudo-monitor sudo-packages sudo-metrics sudo-iso-discovery sudo-iso-worker sudo-iso-reconcile; do
        install -m 0644 "$source_dir/deploy/$name.service" "/etc/systemd/system/$name.service"
        if [[ -f $source_dir/deploy/$name.timer ]]; then
            install -m 0644 "$source_dir/deploy/$name.timer" "/etc/systemd/system/$name.timer"
        fi
    done
    systemctl daemon-reload
    ci_phase=offline_release_install
    # SQLite creates its initial file using the caller's umask. Match the real
    # API unit's 0027 so this first installation satisfies the 0640 DB contract.
    # The outer private setup shell retains 0077 for credentials and scratch data.
    (umask 027; python3 "$source_dir/deploy/deploy_release.py" "$commit" --profile ci-reduced < "$base/release.tar.gz")
    ci_phase=database_permissions
    [[ $(stat -c '%U:%G:%a' /var/lib/sudo-mirror/state.sqlite3) == sudo-app:sudo-app:640 ]]
    ci_phase=application_config_permissions
    [[ $(stat -c '%U:%G:%a' /etc/sudo-mirror/app.env) == root:sudo-app:640 ]]
    ci_phase=authentication_permissions
    [[ $(stat -c '%U:%G:%a' /etc/nginx/sudo-development.htpasswd) == root:www-data:640 ]]
    ci_phase=temporary_tls
    # New per-guest CA/certificate. No ACME calls, public DNS or old TLS keys.
    install -d -m 0700 "$base/tls"
    # Python 3.13+ verifies X.509 strictly: do not rely on distro CA defaults.
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$base/tls/ca.key" \
        -out "$base/tls/ca.pem" -days 2 -subj '/CN=SUDO disposable recovery CI CA' \
        -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -addext 'subjectKeyIdentifier=hash' >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes -keyout "$base/tls/server.key" \
        -out "$base/tls/server.csr" -subj '/CN=dev.sudo.kevin.moe' >/dev/null 2>&1
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
        'keyUsage=critical,digitalSignature,keyEncipherment' \
        'subjectAltName=DNS:dev.sudo.kevin.moe' 'extendedKeyUsage=serverAuth' \
        'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid,issuer' > "$base/tls/extensions"
    openssl x509 -req -in "$base/tls/server.csr" -CA "$base/tls/ca.pem" -CAkey "$base/tls/ca.key" \
        -CAcreateserial -out "$base/tls/server.pem" -days 2 -extfile "$base/tls/extensions" >/dev/null 2>&1
    install -d -m 0755 /etc/letsencrypt/live/dev.sudo.kevin.moe /etc/nginx/sudo-routes
    install -m 0644 "$base/tls/server.pem" /etc/letsencrypt/live/dev.sudo.kevin.moe/fullchain.pem
    install -m 0600 "$base/tls/server.key" /etc/letsencrypt/live/dev.sudo.kevin.moe/privkey.pem
    # Only this disposable guest resolves the fixture certificate name locally.
    # Production address guards are never bypassed or impersonated.
    printf '\n127.0.0.1 dev.sudo.kevin.moe # SUDO disposable recovery endpoint\n' >> /etc/hosts
    install -m 0644 "$base/tls/ca.pem" /usr/local/share/ca-certificates/sudo-recovery-ci.crt
    update-ca-certificates
    install -m 0644 "$source_dir/deploy/nginx-development.conf" /etc/nginx/sites-available/sudo-development
    ci_phase=web_activation
    nginx -t
    systemctl unmask nginx.service
    systemctl enable --now nginx.service sudo-api.service
    systemctl restart nginx.service
    # No application scheduler runs before fixture seed/restore assertions.
    test ! -e /etc/sudo-mirror/runtime-enabled
    test ! -e /var/lib/sudo-recovery/incomplete
    printf 'Disposable guest setup completed.\n'
elif [[ $operation == prepare-restore ]]; then
    ci_phase=verify_empty_destination
    # B was made from the pristine base, then installed the exact same artifact.
    python3 - <<'PY'
import sqlite3
from pathlib import Path
p=Path('/var/lib/sudo-mirror/state.sqlite3')
with sqlite3.connect(p.as_uri()+'?mode=ro',uri=True) as db:
    assert db.execute('SELECT count(*) FROM packages').fetchone()==(6,)
    assert db.execute('SELECT count(*) FROM releases').fetchone()==(9,)
    tables=['jobs','alerts','alert_events','iso_publications','runtime_snapshots']
    if db.execute('PRAGMA user_version').fetchone()[0] >= 4:
        tables.extend(('metric_cursors','metric_daily','metric_peak_buckets','metric_rollup_state'))
    if db.execute('PRAGMA user_version').fetchone()[0] >= 5:
        tables.extend(('network_baseline','network_daily'))
    for table in tables:
        assert db.execute('SELECT count(*) FROM '+table).fetchone()==(0,)
PY
    systemctl stop sudo-api.service
    /opt/sudo/current/.venv/bin/python "$source_dir/scripts/ci_recovery_platform.py" verify-unstarted --commit "$commit"
    ci_phase=remove_empty_fixture_database
    # Delete only B's just-verified empty fixture DB; never a deployed application DB.
    python3 - <<'PY'
from pathlib import Path
for suffix in ('','-wal','-shm'):
    p=Path('/var/lib/sudo-mirror/state.sqlite3'+suffix)
    assert not p.is_symlink()
    p.unlink(missing_ok=True)
PY
    chmod 0600 "$base/age-identity"
    test ! -e /etc/sudo-mirror/runtime-enabled
else
    ci_phase=recovery_activation
    test ! -e /var/lib/sudo-recovery/incomplete
    test ! -e /etc/sudo-mirror/runtime-enabled
    runuser -u sudo-app -- env SUDO_DB_PATH=/var/lib/sudo-mirror/state.sqlite3 \
        /opt/sudo/current/.venv/bin/python -m sudo_mirror queue recover
    # This is a new explicit CI decision; restore itself must not enable runtime.
    install -m 0644 /dev/null /etc/sudo-mirror/runtime-enabled
    systemctl start sudo-iso-reconcile.service
    systemctl enable --now sudo-api.service nginx.service
fi
