#!/usr/bin/env bash
# Install or update the SUDO independent status collector on a dedicated Debian 13 host.
# Certificate issuance is a separate, operator-run step because it accepts CA terms.
set -Eeuo pipefail
umask 022

usage() {
    printf 'Usage: %s --source REPOSITORY_CHECKOUT [--fonts DIRECTORY]\n' "$0"
}

log() {
    printf '%s %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"
}

die() {
    log "ERROR: $*" >&2
    exit 1
}

source_dir='' fonts_dir=''
while (($#)); do
    case "$1" in
        --source)
            (($# >= 2)) || { usage >&2; exit 2; }
            source_dir=$2
            shift 2
            ;;
        --fonts)
            (($# >= 2)) || { usage >&2; exit 2; }
            fonts_dir=$2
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

[[ -n $source_dir ]] || { usage >&2; exit 2; }
[[ $EUID -eq 0 ]] || die "run as root"
[[ -f $source_dir/status/sudo_status/__init__.py ]] || die "source must be a repository checkout"
# shellcheck disable=SC1091
. /etc/os-release
[[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]] || die "Debian 13 is required"

domain=status.sudo.kevin.moe
code=/opt/sudo-status
state=/var/lib/sudo-status
certificate=/etc/letsencrypt/live/$domain/fullchain.pem

log "Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends nginx certbot python3 ca-certificates

if ! id sudo-status >/dev/null 2>&1; then
    useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin sudo-status
fi

log "Installing collector code"
install -d -m 0755 -o root -g root "$code"
staging=$(mktemp -d "$code/.staging.XXXXXX")
trap 'rm -rf "$staging"' EXIT
cp -R "$source_dir/status/sudo_status" "$staging/sudo_status"
find "$staging" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root "$staging"
find "$staging" -type d -exec chmod 0755 {} +
find "$staging" -type f -exec chmod 0644 {} +
(cd "$staging" && python3 -s -B -c 'import sudo_status.cli') || die "collector code failed to import"
rm -rf "$code/sudo_status.previous"
if [[ -d $code/sudo_status ]]; then
    mv "$code/sudo_status" "$code/sudo_status.previous"
fi
mv "$staging/sudo_status" "$code/sudo_status"

log "Preparing state, configuration and page directories"
install -d -m 0755 -o sudo-status -g sudo-status "$state" "$state/public"
install -d -m 0750 -o sudo-status -g sudo-status "$state/exports"
install -d -m 0700 -o root -g root /etc/sudo-status
install -d -m 0755 -o root -g root /var/lib/sudo-status-acme
if [[ -n $fonts_dir ]]; then
    install -d -m 0755 -o root -g root "$state/public/fonts"
    for font in inter-latin-wght-normal.woff2 jetbrains-mono-latin-wght-normal.woff2 \
        m-plus-rounded-1c-latin-800-normal.woff2; do
        if [[ -f $fonts_dir/$font ]]; then
            install -m 0644 -o root -g root "$fonts_dir/$font" "$state/public/fonts/$font"
        else
            log "Font $font not found; the page falls back to system fonts"
        fi
    done
fi

log "Installing systemd units"
for unit in status-collector.service status-export.service status-export.timer; do
    install -m 0644 -o root -g root "$source_dir/deploy/$unit" "/etc/systemd/system/$unit"
done

log "Installing the web server site"
rm -f /etc/nginx/sites-enabled/default
if [[ -f $certificate ]]; then
    install -m 0644 "$source_dir/deploy/status-nginx.conf" /etc/nginx/conf.d/sudo-status.conf
else
    install -m 0644 "$source_dir/deploy/status-nginx-bootstrap.conf" /etc/nginx/conf.d/sudo-status.conf
    log "No certificate yet: serving only ACME challenges over HTTP"
fi
nginx -t
systemctl enable --now nginx
systemctl reload nginx

systemctl daemon-reload
systemctl enable status-collector.service status-export.timer
systemctl restart status-collector.service
systemctl start status-export.timer

if [[ $(timedatectl show --property=NTPSynchronized --value 2>/dev/null) != yes ]]; then
    log "WARNING: the system clock is not NTP-synchronized; slots will be flagged"
fi
systemctl --no-pager --lines=0 status status-collector.service || true

if [[ ! -f $certificate ]]; then
    cat <<EOF

Next step after DNS for $domain points to this host:
  certbot certonly --webroot -w /var/lib/sudo-status-acme -d $domain \\
      --deploy-hook 'systemctl reload nginx'
Then run this installer again to enable HTTPS.
EOF
fi
