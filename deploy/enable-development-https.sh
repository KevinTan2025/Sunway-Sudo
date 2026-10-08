#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

log() { printf '%s %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }
run() { printf '%s RUN' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')"; printf ' %q' "$@"; printf '\n'; "$@"; }
domain='' ipv4=''
while (($#)); do
    case "$1" in
        --domain|--ipv4)
            (($# >= 2)) || die 'Expected a value after the option.'
            if [[ "$1" == --domain ]]; then domain=$2; else ipv4=$2; fi
            shift 2 ;;
        *) die 'Usage: enable-development-https.sh --domain dev.sudo.kevin.moe --ipv4 89.23.82.43' ;;
    esac
done
((EUID == 0)) || die 'Run as root.'
# Deliberately limited to the approved development host; no production target.
[[ "$domain" == dev.sudo.kevin.moe && "$ipv4" == 89.23.82.43 ]] || die 'Unexpected development domain or IPv4.'
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
python3 "$source_dir/runtime_profile.py" --profile mirror-development
for cmd in nginx certbot ufw getent ip python3 openssl systemctl flock install cp mktemp stat readlink grep runuser sha256sum; do
    command -v "$cmd" >/dev/null || die "Missing command: $cmd"
done
exec 9>/run/lock/sudo-development-bootstrap.lock
flock -n 9 || die 'Another development infrastructure operation is running.'
site=/etc/nginx/sites-available/sudo-development
auth=/etc/nginx/sudo-development.htpasswd
hook=/etc/letsencrypt/renewal-hooks/deploy/sudo-development-nginx
marker='# Managed by the SUDO development bootstrap.'
[[ -f "$site" && ! -L "$site" ]] && grep -Fxq "$marker" "$site" || die 'Expected bootstrap site is missing.'
[[ "$(readlink -f /etc/nginx/sites-enabled/sudo-development)" == "$site" ]] || die 'Unexpected site link.'
existing_tls=no
if grep -Eq '^[[:space:]]*ssl_certificate[[:space:]]+' "$site"; then existing_tls=yes; fi
site_digest=$(sha256sum "$site"); site_digest=${site_digest%% *}
# Only these exact non-TLS baselines may be replaced: bootstrap and an
# interrupted ACME setup. A marker alone never permits overwriting app routes.
if [[ "$existing_tls" == no ]]; then
    case "$site_digest" in
        a4504d2b972f279b670677acda9e285dec3a07ffa2513e6ddc8ede4181350136|583e4caaa044fe2d4e63833215072e1d69479dffe165c58491d96421ae4c29b5|7b09b839bb81911c02899df352ecd40b5a857d330ce4d6e0d7011603121c05d5|71050e3dbcda47f0f0ed81b621a7680ecbc1aad617d08379a01232e221dbc6fe) ;;
        *) die 'Non-TLS site differs from the reviewed baseline; preserve it and review the migration.' ;;
    esac
fi
[[ -s "$auth" && ! -L "$auth" && "$(stat -c '%U:%G:%a' "$auth")" == root:www-data:640 ]] || die 'Invalid Basic Auth file permissions.'
run runuser -u www-data -- test -r "$auth"
[[ -s /var/www/sudo-development/index.html && -f /etc/logrotate.d/sudo-development ]] || die 'Complete bootstrap first.'
[[ -d /var/log/sudo-development && -d /etc/ufw ]] || die 'Expected log or UFW directory is missing.'
[[ ! -e "$hook" ]] || grep -Fxq '# Managed by SUDO development HTTPS.' "$hook" || die 'Unmanaged renewal hook exists.'
[[ ! -L "$hook" ]] || die 'Refusing a symbolic link at the renewal hook.'
run nginx -t
run systemctl is-active --quiet nginx.service
# Use DNS directly for AAAA so an /etc/hosts entry cannot hide a bad AAAA.
log "Check getent A and DNS A/AAAA for $domain against local interface addresses."
resolved4=$(getent -s dns ahostsv4 "$domain") || die 'DNS IPv4 resolution failed.'
resolved_dns=$(getent -s dns hosts "$domain") || die 'DNS lookup failed; do not proceed on an unknown AAAA state.'
local_addresses=$(ip -j address show)
python3 - "$ipv4" "$resolved4" "$resolved_dns" "$local_addresses" <<'PY'
import ipaddress, json, sys
expected, answer4, dns, interfaces = sys.argv[1:]
local = {ipaddress.ip_address(a['local']) for i in json.loads(interfaces)
         for a in i.get('addr_info', []) if a.get('scope') == 'global'}
if ipaddress.ip_address(expected) not in local:
    raise SystemExit('Expected development IPv4 is not bound to this host.')
if {r.split()[0] for r in answer4.splitlines() if r.split()} != {expected}:
    raise SystemExit('A records must resolve only to the expected development IPv4.')
for row in dns.splitlines():
    address = ipaddress.ip_address(row.split()[0])
    if address.version == 4 and str(address) != expected:
        raise SystemExit('DNS A does not match the expected development IPv4.')
    if address.version == 6 and address not in local:
        raise SystemExit('DNS AAAA does not match a local global IPv6 address.')
PY

run install -d -m 0700 -o root -g root /root/sudo-tls-backups
backup=$(mktemp -d "/root/sudo-tls-backups/$(date -u +'%Y%m%dT%H%M%SZ').XXXXXX")
log "Back up site, UFW and renewal hook to $backup"
run cp -a --parents "$site" /etc/nginx/sites-enabled/sudo-development /etc/ufw /etc/default/ufw "$backup/"
if [[ -f "$hook" ]]; then run cp -a --parents "$hook" "$backup/"; fi
candidate=$(mktemp /etc/nginx/sites-available/.sudo-development-tls.XXXXXX)
previous=$(mktemp /etc/nginx/sites-available/.sudo-development-previous.XXXXXX)
cleanup() {
    local result=$?
    rm -f -- "$candidate" "$previous"
    if ((result)); then
        log "HTTPS setup failed; no TLS success claimed. SSH/UFW existing rules retained. Backup: $backup" >&2
        log 'The last validated Nginx configuration remains available for ACME diagnostics.' >&2
    fi
}
trap cleanup EXIT
run install -d -m 0755 -o root -g root /var/lib/letsencrypt /var/lib/letsencrypt/.well-known /var/lib/letsencrypt/.well-known/acme-challenge

write_site() {
    local with_tls=$1
    log "Prepare development Nginx configuration (TLS=$with_tls)."
    cat >"$candidate" <<'NGINX'
# Managed by the SUDO development bootstrap.
# Managed by SUDO development HTTPS.
log_format sudo_development '$time_iso8601 $request_method $status $body_bytes_sent $request_time';
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    access_log /var/log/sudo-development/access.log sudo_development;
    # Request errors may contain client identifiers; keep anonymous status counts only.
    error_log /dev/null warn;
    return 444;
}
server {
    listen 80;
    listen [::]:80;
    server_name dev.sudo.kevin.moe;
    server_tokens off;
    access_log /var/log/sudo-development/access.log sudo_development;
    # Request errors may contain client identifiers; keep anonymous status counts only.
    error_log /dev/null warn;
    location ^~ /.well-known/acme-challenge/ {
        root /var/lib/letsencrypt;
        default_type text/plain;
        autoindex off;
        limit_except GET { deny all; }
        try_files $uri =404;
    }
    location / { return 308 https://dev.sudo.kevin.moe$request_uri; }
}
server {
    listen 127.0.0.1:8080;
NGINX
    if [[ "$with_tls" == yes ]]; then
        cat >>"$candidate" <<'NGINX'
    listen 443 ssl;
    listen [::]:443 ssl;
    ssl_certificate /etc/letsencrypt/live/dev.sudo.kevin.moe/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/dev.sudo.kevin.moe/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SUDO_TLS:1m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
NGINX
    fi
    cat >>"$candidate" <<'NGINX'
    server_name dev.sudo.kevin.moe;
    if ($host != dev.sudo.kevin.moe) { return 444; }
    if ($request_method !~ ^(GET|HEAD)$) { return 405; }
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
    add_header Cache-Control "private, no-store" always;
    location = /api { return 404; }
    location ^~ /api/ { return 404; }
    location / { try_files $uri $uri/ =404; }
    location ~ /\. { deny all; }
}
NGINX
    if [[ "$with_tls" == yes ]]; then
        cat >>"$candidate" <<'NGINX'
server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_reject_handshake on;
    access_log /var/log/sudo-development/access.log sudo_development;
    # Request errors may contain client identifiers; keep anonymous status counts only.
    error_log /dev/null warn;
    return 444;
}
NGINX
    fi
    local current_digest
    current_digest=$(sha256sum "$site"); current_digest=${current_digest%% *}
    [[ "$current_digest" == "$site_digest" ]] || die 'Site changed during setup; refusing to overwrite it.'
    run cp -a "$site" "$previous"
    run install -m 0644 -o root -g root "$candidate" "$site"
    if ! run nginx -t || ! run systemctl reload nginx.service; then
        run cp -a "$previous" "$site"
        run nginx -t && run systemctl reload nginx.service
        die 'Nginx configuration failed; previous configuration restored.'
    fi
    site_digest=$(sha256sum "$site"); site_digest=${site_digest%% *}
}

# Once HTTPS exists, preserve the complete site, including future app routes.
if [[ "$existing_tls" == no ]]; then write_site no; else log 'Existing TLS site preserved without rewriting.'; fi
# Do not enable/reset UFW or alter SSH rules; add only the two web allowances.
run ufw allow 80/tcp comment 'SUDO development ACME and redirect'
run ufw allow 443/tcp comment 'SUDO development HTTPS'
run certbot certonly --webroot --webroot-path /var/lib/letsencrypt \
    --non-interactive --agree-tos --register-unsafely-without-email \
    --key-type ecdsa --keep-until-expiring --cert-name "$domain" -d "$domain"
run openssl x509 -in "/etc/letsencrypt/live/$domain/fullchain.pem" -noout -checkhost "$domain" -checkend 0
if [[ "$existing_tls" == no ]]; then
    write_site yes
else
    run nginx -t
    run systemctl reload nginx.service
fi
run install -d -m 0755 -o root -g root /etc/letsencrypt/renewal-hooks/deploy
log "Write renewal deploy hook: $hook"
cat >"$hook" <<'HOOK'
#!/bin/sh
# Managed by SUDO development HTTPS.
set -eu
/usr/sbin/nginx -t
/usr/bin/systemctl reload nginx.service
HOOK
run chmod 0755 "$hook"
run chown root:root "$hook"
run systemctl enable --now certbot.timer
run systemctl is-active --quiet nginx.service
run systemctl is-active --quiet certbot.timer
log "Certificate and renewal configured for $domain. Existing TLS site routes were preserved. Backup: $backup"
log 'External HTTPS, authenticated access and renewal dry-run still require separate verification.'
