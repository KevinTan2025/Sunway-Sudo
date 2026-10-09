#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

usage() {
    printf 'Usage: %s --admin-public-key FILE [--profile mirror-development|development|ci-reduced]\n' "$0"
}

log() {
    printf '%s %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"
}

die() {
    log "ERROR: $*" >&2
    exit 1
}

admin_key_file='' profile=mirror-development
while (($#)); do
    case "$1" in
        --admin-public-key)
            (($# >= 2)) || { usage >&2; exit 2; }
            admin_key_file=$2
            shift 2
            ;;
        --profile)
            (($# >= 2)) || { usage >&2; exit 2; }
            profile=$2
            shift 2
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done

((EUID == 0)) || die 'Run this script as root.'
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# Identity and the existing physical mount are verified before any account/config/data write.
python3 "$script_dir/runtime_profile.py" --profile "$profile" --pre-install
if [[ $profile == mirror-development ]]; then
    for path in /srv/mirror/staging /srv/mirror/published /srv/mirror/.sudo-storage; do
        [[ ! -L $path ]] || die 'Refusing a symbolic-link data directory before bootstrap writes.'
    done
fi
[[ -n "$admin_key_file" && -f "$admin_key_file" ]] || die 'Provide an existing public key file.'
for command in install getent id useradd usermod groupadd gpasswd chown chmod cp date flock \
    stat readlink mktemp grep cut rm ln cat ssh-keygen visudo nginx logrotate systemctl setfacl; do
    command -v "$command" >/dev/null 2>&1 || die "Required command is missing: $command"
done

# shellcheck source=/etc/os-release
source /etc/os-release
[[ "$ID" == debian && "$VERSION_ID" == 13 ]] || die 'This bootstrap supports Debian 13.'
exec 9>/run/lock/sudo-development-bootstrap.lock
flock -n 9 || die 'Another development bootstrap is running.'
ssh-keygen -l -f "$admin_key_file" >/dev/null 2>&1 || die 'The administrator public key is invalid.'
mapfile -t public_key_lines < <(grep -v '^[[:space:]]*$' "$admin_key_file")
((${#public_key_lines[@]} == 1)) || die 'Supply exactly one administrator public key.'
public_key=${public_key_lines[0]%$'\r'}
[[ "$public_key" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))[[:space:]] ]] \
    || die 'Supply a plain OpenSSH public key, without authorized_keys options.'

auth_file=/etc/nginx/sudo-development.htpasswd
[[ -s "$auth_file" && ! -L "$auth_file" ]] || die "Create the Basic Auth file first: $auth_file"
[[ "$(stat -c '%U:%G:%a' "$auth_file")" == root:www-data:640 ]] \
    || die 'The Basic Auth file must be owned by root:www-data with mode 0640.'
getent group www-data >/dev/null || die 'The www-data group is missing.'
getent group adm >/dev/null || die 'The adm group is missing.'

site_file=/etc/nginx/sites-available/sudo-development
site_link=/etc/nginx/sites-enabled/sudo-development
default_link=/etc/nginx/sites-enabled/default
managed_marker='# Managed by the SUDO development bootstrap.'
preserve_https_site=false
for managed_file in "$site_file" /etc/sudoers.d/sudo-dev \
    /etc/systemd/journald.conf.d/sudo-development.conf \
    /etc/logrotate.d/sudo-development; do
    [[ ! -L "$managed_file" ]] || die "Refusing a symbolic link at $managed_file"
    if [[ -e "$managed_file" ]]; then
        grep -Fxq "$managed_marker" "$managed_file" \
            || die "An unmanaged configuration already exists: $managed_file"
    fi
done
if [[ -f "$site_file" ]] && grep -Eq '^[[:space:]]*ssl_certificate[[:space:]]' "$site_file"; then
    preserve_https_site=true
fi
if [[ -e "$site_link" || -L "$site_link" ]]; then
    [[ -L "$site_link" && "$(readlink -f "$site_link")" == "$site_file" ]] \
        || die 'The development site link points to an unexpected configuration.'
fi
if [[ -e "$default_link" || -L "$default_link" ]]; then
    [[ -L "$default_link" && "$(readlink -f "$default_link")" == /etc/nginx/sites-available/default ]] \
        || die 'The default site is not the expected Debian symbolic link.'
fi
for managed_directory in /opt/sudo /opt/sudo/releases /etc/sudo-mirror \
    /var/lib/sudo-mirror /srv/mirror /srv/mirror/staging /srv/mirror/published \
    /var/www/sudo-development /var/log/sudo-development /home/sudo-dev /home/sudo-deploy; do
    [[ ! -L "$managed_directory" ]] || die "Refusing a symbolic link at $managed_directory"
    [[ ! -e "$managed_directory" || -d "$managed_directory" ]] \
        || die "Expected a directory at $managed_directory"
done
bootstrap_index=/var/www/sudo-development/index.html
[[ ! -L "$bootstrap_index" ]] || die "Refusing a symbolic link at $bootstrap_index"
[[ ! -e "$bootstrap_index" || -f "$bootstrap_index" ]] \
    || die "Expected a regular file at $bootstrap_index"

install -d -m 0700 -o root -g root /root/sudo-bootstrap-backups
backup_dir=$(mktemp -d "/root/sudo-bootstrap-backups/$(date -u +'%Y%m%dT%H%M%SZ').XXXXXX")
declare -A backed_up=()
backup() {
    local path=$1
    [[ -z "${backed_up[$path]+present}" ]] || return 0
    if [[ -e "$path" || -L "$path" ]]; then
        cp -a --parents -- "$path" "$backup_dir/"
    else
        printf '%s\n' "$path" >>"$backup_dir/previously-absent.txt"
    fi
    backed_up[$path]=1
}

temporary_files=()
cleanup() {
    local exit_status=$?
    if ((${#temporary_files[@]})); then
        rm -f -- "${temporary_files[@]}"
    fi
    if ((exit_status)); then
        log "Bootstrap stopped. Configuration backups: $backup_dir" >&2
    fi
}
trap cleanup EXIT
log "Configuration backup directory: $backup_dir"

for account_file in /etc/passwd /etc/shadow /etc/group /etc/gshadow \
    /etc/subuid /etc/subgid; do
    backup "$account_file"
done

ensure_login_account() {
    local account=$1
    local home_owner=${2:-$account}
    if id "$account" >/dev/null 2>&1; then
        [[ "$(getent passwd "$account" | cut -d: -f6)" == "/home/$account" ]] \
            || die "Unexpected home directory for $account"
        (( $(id -u "$account") >= 1000 )) || die "Unexpected system account: $account"
    else
        useradd --create-home --user-group --shell /bin/bash "$account"
    fi
    getent group "$account" >/dev/null || die "The primary group is missing for $account"
    usermod --lock --shell /bin/bash "$account"
    install -d -m 0750 -o "$home_owner" -g "$account" "/home/$account"
}

ensure_login_account sudo-dev
ensure_login_account sudo-deploy root
if id sudo-app >/dev/null 2>&1; then
    (( $(id -u sudo-app) > 0 && $(id -u sudo-app) < 1000 )) \
        || die 'sudo-app exists but is not a system account.'
else
    useradd --system --no-create-home --home-dir /nonexistent \
        --user-group --shell /usr/sbin/nologin sudo-app
fi
usermod --lock --shell /usr/sbin/nologin sudo-app
getent group sudo-code >/dev/null || groupadd --system sudo-code
usermod --append --groups sudo-code sudo-app
usermod --append --groups sudo-code sudo-deploy
case " $(id -nG sudo-deploy) " in
    *' sudo-app '*) gpasswd --delete sudo-deploy sudo-app >/dev/null ;;
esac

[[ ! -L /home/sudo-dev/.ssh ]] || die 'Refusing a symbolic link at the administrator SSH directory.'
install -d -m 0700 -o sudo-dev -g sudo-dev /home/sudo-dev/.ssh
authorized_keys=/home/sudo-dev/.ssh/authorized_keys
[[ ! -L "$authorized_keys" ]] || die 'Refusing a symbolic link at authorized_keys.'
backup "$authorized_keys"
if [[ ! -f "$authorized_keys" ]]; then
    install -m 0600 -o sudo-dev -g sudo-dev /dev/null "$authorized_keys"
fi
if ! grep -Fxq "$public_key" "$authorized_keys"; then
    printf '\n%s\n' "$public_key" >>"$authorized_keys"
fi
chown sudo-dev:sudo-dev "$authorized_keys"
chmod 0600 "$authorized_keys"
unset public_key public_key_lines

sudoers_temp=$(mktemp /etc/sudoers.d/.sudo-dev.XXXXXX)
temporary_files+=("$sudoers_temp")
printf '%s\nsudo-dev ALL=(ALL:ALL) NOPASSWD: ALL\n' "$managed_marker" >"$sudoers_temp"
chmod 0440 "$sudoers_temp"
visudo -cf "$sudoers_temp" >/dev/null
backup /etc/sudoers.d/sudo-dev
install -m 0440 -o root -g root "$sudoers_temp" /etc/sudoers.d/sudo-dev
visudo -c >/dev/null
log 'Prepared administrator, deployment and application accounts; administrator key installed.'

install -d -m 0755 -o root -g root /opt/sudo
if [[ $profile != mirror-development ]]; then install -d -m 0755 -o root -g root /srv/mirror; fi
# The trusted installer owns the release namespace; CI can only submit artifacts.
install -d -m 0751 -o root -g sudo-code /opt/sudo/releases
chmod 00751 /opt/sudo/releases
install -d -m 0750 -o root -g sudo-app /etc/sudo-mirror
install -d -m 0750 -o sudo-app -g sudo-app /var/lib/sudo-mirror
install -d -m 0700 -o sudo-app -g sudo-app /srv/mirror/staging
install -d -m 2750 -o sudo-app -g www-data /srv/mirror/published
install -d -m 0750 -o root -g www-data /var/www/sudo-development
if [[ ! -e "$bootstrap_index" ]]; then
backup "$bootstrap_index"
cat >"$bootstrap_index" <<'HTML'
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>SUDO development environment</title>
</head>
<body>
  <h1>SUDO development environment</h1>
  <p>Infrastructure preparation is in progress.</p>
  <p>This page confirms access to the development web server. It does not report mirror, API, package cache or ISO synchronization status.</p>
</body>
</html>
HTML
chown root:www-data "$bootstrap_index"
chmod 0640 "$bootstrap_index"
else
    log 'Preserving the existing development index page.'
fi
log 'Prepared release, configuration, runtime, staging and publication directories.'

backup "$site_file"
if [[ "$preserve_https_site" == true ]]; then
    log 'Preserving the existing HTTPS development site configuration.'
else
cat >"$site_file" <<'NGINX'
# Managed by the SUDO development bootstrap.
log_format sudo_development '$time_iso8601 $request_method $status $body_bytes_sent $request_time';

server {
    listen 127.0.0.1:8080;
    server_name dev.sudo.kevin.moe;
    server_tokens off;

    root /var/www/sudo-development;
    index index.html;
    autoindex off;

    auth_basic "SUDO development";
    auth_basic_user_file /etc/nginx/sudo-development.htpasswd;

    access_log /var/log/sudo-development/access.log sudo_development;
    # Request errors may contain client identifiers; keep anonymous status counts only.
    error_log /dev/null warn;

    add_header X-Content-Type-Options nosniff always;
    add_header X-Robots-Tag "noindex, nofollow" always;

    location / {
        limit_except GET {
            deny all;
        }
        try_files $uri $uri/ =404;
    }

    location ~ /\. {
        deny all;
    }
}
NGINX
fi
chmod 0644 "$site_file"
chown root:root "$site_file"
backup "$site_link"
[[ -L "$site_link" ]] || ln -s "$site_file" "$site_link"
if [[ -L "$default_link" ]]; then
    backup "$default_link"
    rm -- "$default_link"
fi

install -d -m 0755 -o root -g root /etc/systemd/journald.conf.d
backup /etc/systemd/journald.conf.d/sudo-development.conf
cat >/etc/systemd/journald.conf.d/sudo-development.conf <<'JOURNAL'
# Managed by the SUDO development bootstrap.
[Journal]
Storage=persistent
RuntimeMaxUse=32M
RuntimeMaxFileSize=8M
SystemMaxUse=128M
SystemMaxFileSize=16M
MaxRetentionSec=7day
JOURNAL
chmod 0644 /etc/systemd/journald.conf.d/sudo-development.conf

backup /etc/logrotate.d/sudo-development
cat >/etc/logrotate.d/sudo-development <<'LOGROTATE'
# Managed by the SUDO development bootstrap.
# The private directory avoids the Debian /var/log/nginx/*.log rule.
/var/log/sudo-development/access.log {
    daily
    rotate 7
    maxage 7
    compress
    missingok
    notifempty
    create 0640 www-data adm
    sharedscripts
    postrotate
        if [ -r /run/nginx.pid ]; then
            kill -USR1 "$(cat /run/nginx.pid)"
        fi
    endscript
}

LOGROTATE
chmod 0644 /etc/logrotate.d/sudo-development
install -d -m 0750 -o root -g adm /var/log/sudo-development
# Workers reopen their own logs after rotation; directory listing stays private.
setfacl --no-mask -m u:www-data:--x /var/log/sudo-development
for log_file in /var/log/sudo-development/access.log; do
    [[ ! -L "$log_file" ]] || die "Refusing a symbolic link at $log_file"
    if [[ ! -e "$log_file" ]]; then
        install -m 0640 -o www-data -g adm /dev/null "$log_file"
    else
        chown www-data:adm "$log_file"
        chmod 0640 "$log_file"
    fi
done

nginx -t
logrotate --debug /etc/logrotate.conf >/dev/null 2>&1
systemctl daemon-reload
systemctl restart systemd-journald.service
systemctl unmask nginx.service >/dev/null
systemctl enable nginx.service >/dev/null
systemctl enable --now logrotate.timer >/dev/null
systemctl restart nginx.service
systemctl is-active --quiet nginx.service
systemctl is-active --quiet systemd-journald.service
log 'Validated configuration and started the authenticated development site.'
log "Bootstrap complete. Configuration backups: $backup_dir"
