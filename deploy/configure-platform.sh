#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }
[[ ${1:-} == '' || ${1:-} == --activate-web ]] || exit 2
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
python3 "$source_dir/runtime_profile.py" --profile mirror-development
exec 9>/run/lock/sudo-development-bootstrap.lock
flock -n 9 || { echo 'Another infrastructure operation is running.' >&2; exit 1; }
for account in sudo-app sudo-deploy; do id "$account" >/dev/null; done
getent group sudo-code >/dev/null
python3 -m venv --help >/dev/null
for path in /opt/sudo /opt/sudo/releases /etc/sudo-mirror /var/lib/sudo-deploy; do
    [[ ! -L "$path" ]] || { echo "Unexpected symbolic link: $path" >&2; exit 1; }
done
install -d -m 0755 -o root -g root /opt/sudo
install -d -m 0751 -o root -g sudo-code /opt/sudo/releases
chmod 00751 /opt/sudo/releases
install -d -m 0710 -o root -g sudo-code /var/lib/sudo-deploy
install -d -m 0750 -o root -g sudo-app /etc/sudo-mirror
install -m 0755 -o root -g root "$source_dir/deploy_release.py" /usr/local/sbin/sudo-deploy-release
install -m 0644 -o root -g root "$source_dir/runtime_profile.py" /usr/local/sbin/runtime_profile.py
install -m 0755 -o root -g root "$source_dir/deploy_entry.sh" /usr/local/sbin/sudo-deploy-entry
install -m 0644 -o root -g root "$source_dir/sudo-api.service" /etc/systemd/system/sudo-api.service
install -m 0644 -o root -g root "$source_dir/sudo-monitor.service" /etc/systemd/system/sudo-monitor.service
install -m 0644 -o root -g root "$source_dir/sudo-monitor.timer" /etc/systemd/system/sudo-monitor.timer
if [[ ! -e /etc/sudo-mirror/app.env ]]; then
    install -m 0640 -o root -g sudo-app "$source_dir/app.env.example" /etc/sudo-mirror/app.env
fi
[[ ! -L /etc/sudo-mirror/app.env ]] || exit 1
grep -Fxq 'SUDO_TRUST_PROXY_AUTH=1' /etc/sudo-mirror/app.env || {
    echo 'Expected trusted local proxy setting is missing; review app.env.' >&2; exit 1;
}
sudoers=$(mktemp /etc/sudoers.d/.sudo-deploy.XXXXXX)
trap 'rm -f -- "$sudoers"' EXIT
printf 'sudo-deploy ALL=(root) NOPASSWD: /usr/local/sbin/sudo-deploy-release *\n' > "$sudoers"
chmod 0440 "$sudoers"
visudo -cf "$sudoers"
install -m 0440 -o root -g root "$sudoers" /etc/sudoers.d/sudo-deploy
systemctl daemon-reload
systemctl enable sudo-api.service
if [[ -x /opt/sudo/current/.venv/bin/python ]]; then
    systemd-analyze verify /etc/systemd/system/sudo-api.service /etc/systemd/system/sudo-monitor.service /etc/systemd/system/sudo-monitor.timer
fi
echo 'Trusted installer and API unit configured.'
if [[ ${1:-} == --activate-web ]]; then
    test -s /opt/sudo/current/frontend/index.html
    curl --fail --silent --max-time 5 http://127.0.0.1:8000/readyz
    runuser -u www-data -- test -r /opt/sudo/current/frontend/index.html
    site=/etc/nginx/sites-available/sudo-development
    [[ -f "$site" && ! -L "$site" ]]
    grep -Fxq '# Managed by SUDO development HTTPS.' "$site"
    [[ "$(readlink -f /etc/nginx/sites-enabled/sudo-development)" == "$site" ]]
    nginx -t
    install -d -m 0700 -o root -g root /root/sudo-platform-backups
    backup=$(mktemp /root/sudo-platform-backups/nginx.XXXXXX)
    cp -a -- "$site" "$backup"
    install -m 0644 -o root -g root "$source_dir/nginx-development.conf" "$site"
    if ! nginx -t || ! systemctl reload nginx.service; then
        cp -a -- "$backup" "$site"
        nginx -t && systemctl reload nginx.service
        echo 'Web activation failed; previous configuration restored.' >&2
        exit 1
    fi
    echo "Application web routes enabled; previous site: $backup"
    systemctl start sudo-monitor.service
    systemctl enable --now sudo-monitor.timer
fi
