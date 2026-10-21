#!/usr/bin/env bash
# Install or update the SUDO independent status collector on a dedicated Debian 13 host.
# Certificate issuance is a separate, operator-run step because it accepts CA terms.
# --harden-ssh moves administration to key-only SSH on port 53808 behind ufw. A rollback timer
# undoes it unless --confirm-ssh runs from a new session on that port within ten minutes.
set -Eeuo pipefail
umask 022

usage() {
    printf 'Usage: %s --source REPOSITORY_CHECKOUT [--fonts DIRECTORY] [--harden-ssh]\n' "$0"
    printf '       %s --confirm-ssh\n' "$0"
}

log() {
    printf '%s %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"
}

die() {
    log "ERROR: $*" >&2
    exit 1
}

admin_port=53808
sshd_main=/etc/ssh/sshd_config
ssh_dropin=/etc/ssh/sshd_config.d/00-sudo-status.conf
include_line='Include /etc/ssh/sshd_config.d/*.conf'
ssh_backups=/root/sudo-status-ssh-backup
rollback_unit=sudo-status-ssh-rollback
rollback_seconds=600

# Drop-ins apply only when the main file includes them before its own settings.
ensure_include() {
    local config=$1 first
    first=$(awk '!/^[[:space:]]*(#|$)/ { print; exit }' "$config")
    if [[ $first != "$include_line" ]]; then
        {
            printf '%s\n' "$include_line"
            grep -vxF "$include_line" "$config" || true
        } >"$config.sudo-status"
        install -m 0644 "$config.sudo-status" "$config"
        rm -f "$config.sudo-status"
    fi
}

# One "allow PORT/tcp" line per added rule, without comments.
firewall_rules() {
    ufw show added | sed -n "/^ufw /{s/^ufw //;s/ comment '[^']*'\$//;p}" | sort
}

# sshd -T prints the settings that a new connection would get.
check_ssh_policy() {
    local effective setting
    effective=$(sshd -T)
    for setting in "port $admin_port" 'pubkeyauthentication yes' 'passwordauthentication no' \
        'kbdinteractiveauthentication no' 'authenticationmethods publickey' \
        'permitrootlogin without-password' 'maxauthtries 3' 'logingracetime 20' \
        'allowusers root'; do
        [[ $(awk -v name="${setting%% *}" '$1 == name' <<<"$effective") == "$setting" ]] ||
            die "sshd would not enforce '$setting'"
    done
}

harden_ssh_access() {
    local policy=$source_dir/deploy/status-sshd.conf session_port='' backup restore_dropin deadline
    [[ -f $policy ]] || die "source has no deploy/status-sshd.conf"
    ssh-keygen -l -f /root/.ssh/authorized_keys >/dev/null 2>&1 ||
        die "root has no key in /root/.ssh/authorized_keys; key-only SSH would lock everyone out"
    if systemctl is-active --quiet ssh.socket; then
        die "ssh.socket is active, so sshd would ignore the Port setting"
    fi
    if [[ $(systemctl show --property=LoadState --value "$rollback_unit.timer") == loaded ]] ||
        systemctl is-active --quiet "$rollback_unit.service"; then
        die "an earlier --harden-ssh still awaits --confirm-ssh or its rollback"
    fi
    read -r _ _ _ session_port _ <<<"${SSH_CONNECTION:-}"
    [[ -z $session_port || $session_port =~ ^[0-9]+$ ]] || die "cannot read the SSH session port"

    log "Installing the firewall"
    apt-get install -y -q --no-install-recommends ufw
    grep -Eqx 'IPV6="?yes"?' /etc/default/ufw || die "ufw must filter IPv6 (IPV6=yes)"

    log "Saving the SSH configuration and arming the rollback"
    backup=$ssh_backups/$(date -u +%Y%m%dT%H%M%SZ)
    install -d -m 0700 -o root -g root "$ssh_backups" "$backup"
    cp -p "$sshd_main" "$backup/sshd_config"
    if [[ -e $ssh_dropin ]]; then
        cp -p "$ssh_dropin" "$backup/00-sudo-status.conf"
        restore_dropin="cp -p $backup/00-sudo-status.conf $ssh_dropin"
    else
        restore_dropin="rm -f $ssh_dropin"
    fi
    cat >"$backup/rollback.sh" <<EOF
#!/bin/sh
# Restores SSH access as it was before install-status.sh --harden-ssh.
ufw --force disable
cp -p $backup/sshd_config $sshd_main
$restore_dropin
sshd -t && systemctl reload ssh.service
EOF
    chmod 0700 "$backup/rollback.sh"
    systemd-run --quiet --unit="$rollback_unit" --collect --on-active="${rollback_seconds}s" \
        --timer-property=AccuracySec=1s --timer-property=RemainAfterElapse=no \
        /bin/sh "$backup/rollback.sh"
    deadline=$(date -u -d "+$rollback_seconds seconds" +'%Y-%m-%dT%H:%M:%SZ')
    log "Rollback armed for $deadline"

    log "Moving SSH to key-only login on port $admin_port"
    ensure_include "$sshd_main"
    install -m 0600 -o root -g root "$policy" "$ssh_dropin"
    sshd -t
    check_ssh_policy
    systemctl reload ssh.service

    log "Allowing only SSH, HTTP and HTTPS through the firewall"
    ufw --force reset >/dev/null
    ufw default deny incoming
    ufw default allow outgoing
    ufw allow "$admin_port/tcp" comment 'SUDO status administration SSH'
    ufw allow 80/tcp comment 'SUDO status page'
    ufw allow 443/tcp comment 'SUDO status page'
    # The current session's port stays open until the new port is proven.
    if [[ -n $session_port && ! $session_port =~ ^($admin_port|80|443)$ ]]; then
        ufw allow "$session_port/tcp" comment 'Current SSH session until --confirm-ssh'
    fi
    ufw --force enable

    cat <<EOF

Keep this session open. From a new terminal, log in on port $admin_port and confirm:
  ssh -p $admin_port root@HOST
  $source_dir/deploy/install-status.sh --confirm-ssh
Otherwise $rollback_unit restores the saved SSH files and disables ufw at $deadline.
EOF
}

confirm_ssh_access() {
    local session_port='' status expected rule
    read -r _ _ _ session_port _ <<<"${SSH_CONNECTION:-}"
    [[ $session_port == "$admin_port" ]] ||
        die "run --confirm-ssh from a new SSH session on port $admin_port"
    check_ssh_policy
    status=$(ufw status verbose)
    [[ $status == *'Status: active'* && $status == *'Default: deny (incoming), allow (outgoing)'* ]] ||
        die "ufw is not enforcing a default-deny policy"
    grep -Eqx 'IPV6="?yes"?' /etc/default/ufw || die "ufw must filter IPv6 (IPV6=yes)"
    if systemctl is-active --quiet "$rollback_unit.service"; then
        die "the rollback is already running"
    fi
    if [[ $(systemctl show --property=LoadState --value "$rollback_unit.timer") == loaded ]]; then
        systemctl stop "$rollback_unit.timer"
        log "Rollback cancelled"
    else
        log "No rollback was pending"
    fi

    # Drop the previous session's port, normally 22, and anything else outside the final set.
    while read -r -a rule; do
        case "${rule[*]}" in
            "allow $admin_port/tcp" | 'allow 80/tcp' | 'allow 443/tcp') ;;
            *)
                ufw --force delete "${rule[@]}" </dev/null >/dev/null
                log "Removed firewall rule: ${rule[*]}"
                ;;
        esac
    done < <(firewall_rules)
    expected=$(printf 'allow %s/tcp\n' "$admin_port" 80 443 | sort)
    [[ $(firewall_rules) == "$expected" ]] ||
        die "firewall rules are not exactly $admin_port, 80 and 443"
    log "Confirmed: key-only SSH on port $admin_port; the firewall admits only $admin_port, 80 and 443"
}

source_dir='' fonts_dir='' harden=0 confirm=0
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
        --harden-ssh)
            harden=1
            shift
            ;;
        --confirm-ssh)
            confirm=1
            shift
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

if ((confirm)); then
    if [[ -n $source_dir || -n $fonts_dir ]] || ((harden)); then
        usage >&2
        exit 2
    fi
    [[ $EUID -eq 0 ]] || die "run as root"
    confirm_ssh_access
    exit 0
fi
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

if ((harden)); then
    harden_ssh_access
fi
