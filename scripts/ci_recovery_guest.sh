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
[[ $operation == setup || $operation == prepare-restore || $operation == activate ]] || exit 2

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
        apt-cacher-ng debian-keyring ubuntu-keyring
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
    bash "$source_dir/deploy/bootstrap-development.sh" --admin-public-key "$base/admin-key.pub"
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
    (umask 027; python3 "$source_dir/deploy/deploy_release.py" "$commit" < "$base/release.tar.gz")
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
