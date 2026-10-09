#!/usr/bin/env bash
# Managed by SUDO development APT. Explicit apply only; never formats an existing image.
set -Eeuo pipefail
umask 027
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
mode=${1:-}; shift || true
[[ $mode == --apply || $mode == --configure || $mode == --activate ]] || die 'Usage: apt-bootstrap.sh --apply|--configure|--activate [--profile mirror-development|development|ci-reduced] [--commit SHA]'
profile=mirror-development commit=''
while (($#)); do
    case "$1" in
        --profile|--commit)
            (($# >= 2)) || die 'Missing profile option value.'
            if [[ $1 == --profile ]]; then profile=$2; else commit=$2; fi
            shift 2 ;;
        *) die 'Unknown profile option.' ;;
    esac
done
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
guard=(--profile "$profile")
[[ -z $commit ]] || guard+=(--commit "$commit")
profile_json=$(python3 "$script_dir/runtime_profile.py" "${guard[@]}")
printf '%s\n' "$profile_json"
for command in flock stat findmnt mountpoint fallocate mkfs.ext4 blkid losetup systemctl systemd-analyze nginx install python3 setfacl; do
    command -v "$command" >/dev/null || die "Missing prerequisite: $command"
done
[[ -x /usr/sbin/apt-cacher-ng && -x /usr/lib/apt-cacher-ng/acngtool ]] || die 'Install apt-cacher-ng while its vendor service is masked before running this script.'
getent passwd apt-cacher-ng >/dev/null || die 'Package account is missing.'
[[ -f /etc/sudo-mirror/app.env && ! -L /etc/sudo-mirror/app.env ]] || die 'Configure the application environment before APT storage.'
image_dir=/var/lib/sudo-storage
mount_template=apt-cache.mount
if [[ $profile == mirror-development ]]; then
    image_dir=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["storage_image_dir"])' "$profile_json")
    [[ $image_dir == /srv/mirror/.sudo-storage ]] || die 'Unexpected physical storage image directory.'
    mount_template=apt-cache-mirror.mount
    root_free=$(df --output=avail -B1 / | tail -n 1 | tr -d ' ')
    (( root_free >= 2147483648 )) || die 'Root filesystem must retain its independent 2 GiB reserve.'
    if [[ -e $image_dir || -L $image_dir ]]; then
        [[ -d $image_dir && ! -L $image_dir && $(stat -c '%U:%G:%a' "$image_dir") == root:root:700 ]] || die 'Existing image directory is not root-private.'
    fi
fi
image=$image_dir/apt-cache.ext4
mount_dir=/var/cache/sudoapt
config_dir=/etc/sudo-apt
service=/etc/systemd/system/apt-cacher-ng.service
marker='Managed by SUDO development APT'
if [[ $profile == mirror-development ]]; then
    for path in "$image_dir" "$image" "$mount_dir" "$config_dir" /var/log/sudo-apt /var/log/sudo-downloads; do
        [[ ! -L $path ]] || die 'Refusing a symlink before cache configuration writes.'
    done
fi
exec 9>/run/lock/sudo-apt-bootstrap.lock
flock -n 9 || die 'Another APT bootstrap is running.'

activate_apt() {
    for path in "$image_dir" "$mount_dir" "$config_dir" "$image"; do
        [[ ! -L $path ]] || die 'Cache activation refuses symbolic-link paths.'
    done
    [[ -f $image && $(stat -c '%u:%s' "$image") == 0:1073741824 ]] || die 'Cache image identity differs.'
    (( $(stat -c %b "$image") * 512 >= 1073741824 )) || die 'Cache image is not physically reserved.'
    [[ $(findmnt -n -o FSTYPE --mountpoint "$mount_dir") == ext4 ]] || die 'Cache filesystem is not mounted.'
    local device
    device=$(findmnt -n -o SOURCE --mountpoint "$mount_dir")
    [[ $device == /dev/loop* && $(losetup -n -O BACK-FILE "$device" | xargs) == "$image" ]] || die 'Cache filesystem backing mismatch.'
    for option in nodev nosuid noexec; do
        findmnt -n -o OPTIONS --mountpoint "$mount_dir" | tr ',' '\n' | grep -Fxq "$option" || die "Cache mount lacks $option."
    done
    [[ -f $config_dir/acng.conf && ! -L $config_dir/acng.conf ]] && grep -Fq "$marker" "$config_dir/acng.conf" || die 'Managed cache configuration is missing.'
    cmp -s "$script_dir/apt-cache.service" "$service" || die 'Cache unit differs from reviewed source.'
    cmp -s "$script_dir/apt-maintenance.service" /etc/systemd/system/sudo-apt-maintenance.service || die 'Cache maintenance unit differs from reviewed source.'
    systemctl enable --now apt-cacher-ng.service sudo-apt-maintenance.timer
    # cfgdump skips complex options, so it cannot establish daemon readiness.
    ready=0
    for attempt in {1..20}; do
        if systemctl is-active --quiet apt-cacher-ng.service && ss -lntH 'sport = :3142' | grep -Fq '127.0.0.1:3142'; then
            ready=1
            break
        fi
        sleep 1
    done
    [[ $ready == 1 ]] || die 'APT daemon did not bind its loopback listener; inspect its journal.'
}
if [[ $mode == --activate ]]; then
    activate_apt
    exit
fi

for path in "$image_dir" "$mount_dir" "$config_dir" /var/log/sudo-apt /var/log/sudo-downloads; do
    [[ ! -L $path ]] || die "Refusing symlink: $path"
done
for path in "$service" /etc/systemd/system/var-cache-sudoapt.mount /etc/systemd/system/sudo-apt-maintenance.service /etc/systemd/system/sudo-apt-maintenance.timer; do
    if [[ -L $path ]]; then
        [[ $path == "$service" && $(readlink "$path") == /dev/null ]] || die "Refusing existing unit symlink: $path"
    elif [[ -e $path ]]; then
        grep -Fq "$marker" "$path" || die "Refusing unmanaged unit: $path"
    fi
done
if [[ -d $config_dir ]]; then
    while IFS= read -r -d '' path; do
        [[ $path == "$config_dir/acng.conf" && ! -L $path ]] && grep -Fq "$marker" "$path" || die 'Refusing an unmanaged ACNG configuration directory.'
    done < <(find "$config_dir" -mindepth 1 -maxdepth 1 -print0)
fi
if systemctl is-active --quiet apt-cacher-ng.service; then
    [[ -f $config_dir/acng.conf ]] && grep -Fq "$marker" "$config_dir/acng.conf" || die 'An unmanaged APT cache is already running.'
fi

if [[ $profile == mirror-development && -e $image_dir ]]; then
    [[ -d $image_dir && ! -L $image_dir && $(stat -c '%U:%G:%a' "$image_dir") == root:root:700 ]] || die 'Existing image directory is not root-private.'
fi
install -d -m 0700 -o root -g root "$image_dir"
install -d -m 0750 -o root -g apt-cacher-ng "$config_dir"
install -d -m 2750 -o apt-cacher-ng -g sudo-app /var/log/sudo-apt
install -d -m 2750 -o root -g sudo-app /var/log/sudo-downloads
# Grant log reopening without adding workers to the log-reader group.
setfacl --no-mask -m u:www-data:--x /var/log/sudo-downloads
if [[ ! -e /var/log/sudo-downloads/apt.log ]]; then
    install -m 0640 -o www-data -g sudo-app /dev/null /var/log/sudo-downloads/apt.log
fi
[[ ! -L /var/log/sudo-downloads/apt.log ]] || die 'Refusing a symlinked download log.'
backup=$(mktemp -d /root/sudo-apt-backup.XXXXXX)
chmod 0700 "$backup"
for path in "$service" /etc/systemd/system/var-cache-sudoapt.mount /etc/systemd/system/sudo-apt-maintenance.service /etc/systemd/system/sudo-apt-maintenance.timer "$config_dir/acng.conf" /etc/default/apt-cacher-ng; do
    if [[ -e $path || -L $path ]]; then cp -a --parents -- "$path" "$backup/"; fi
done
temporary=
on_exit() {
    result=$?
    if [[ -n $temporary && -f $temporary && $temporary == "$image_dir"/apt-new.* ]]; then rm -f -- "$temporary"; fi
    if (( result != 0 )); then printf 'APT setup incomplete; inspect service state. Existing config backup: %s\n' "$backup" >&2; fi
}
trap on_exit EXIT

stop_optional_unit() {
    local load
    load=$(systemctl show "$1" --property=LoadState --value) || [[ $load == not-found ]] || die "Cannot inspect $1"
    case "$load" in
        not-found) return ;;
        loaded|masked) systemctl stop "$1" ;;
        *) die "Unexpected unit state for $1: $load" ;;
    esac
}
stop_optional_unit sudo-apt-maintenance.timer
stop_optional_unit sudo-apt-maintenance.service
systemctl stop apt-cacher-ng.service
if [[ -e $image || -L $image ]]; then
    [[ -f $image && ! -L $image && $(stat -c %u "$image") == 0 ]] || die 'Existing cache image is not a root-owned regular file.'
    [[ $(stat -c %s "$image") == 1073741824 ]] || die 'Existing image is not exactly 1 GiB; no resize/format will be attempted.'
    [[ $(blkid -p -s TYPE -o value "$image") == ext4 && $(blkid -p -s LABEL -o value "$image") == sudoapt ]] || die 'Existing image identity does not match; refusing to format it.'
else
    mountpoint -q "$mount_dir" && die 'Mountpoint is occupied without the expected image.'
    free_bytes=$(df --output=avail -B1 "$image_dir" | tail -n 1 | tr -d ' ')
    (( free_bytes >= 3221225472 )) || die 'Creating the image requires at least 3 GiB free, preserving 2 GiB outside the cache.'
    temporary=$(mktemp "$image_dir/apt-new.XXXXXX")
    chmod 0600 "$temporary"
    fallocate -l 1073741824 "$temporary"
    # Lazy inode zeroing after loop mount can punch holes in a reserved file.
    mkfs.ext4 -F -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 -m 0 -L sudoapt "$temporary"
    # Hard-link creation is atomic and cannot overwrite an existing target.
    ln -- "$temporary" "$image"
    rm -- "$temporary"
    temporary=
fi
chmod 0600 "$image"
# Filesystem creation or a prior trim may leave holes in the backing file.
# Reserving the existing logical length preserves its contents and UUID.
allocated=$(( $(stat -c %b "$image") * 512 ))
missing=$(( 1073741824 > allocated ? 1073741824 - allocated : 0 ))
free_bytes=$(df --output=avail -B1 "$image_dir" | tail -n 1 | tr -d ' ')
(( free_bytes >= missing + 2147483648 )) || die 'Cache backing allocation would consume the 2 GiB system reserve.'
fallocate -l 1073741824 "$image"
if ! mountpoint -q "$mount_dir"; then
    if [[ -d $mount_dir ]] && [[ -n $(find "$mount_dir" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
        die 'Unmounted cache mountpoint is not empty; refusing to hide existing data.'
    fi
    install -d -m 0550 -o root -g apt-cacher-ng "$mount_dir"
fi
install -m 0644 -o root -g root "$script_dir/$mount_template" /etc/systemd/system/var-cache-sudoapt.mount
systemctl daemon-reload
systemctl enable --now var-cache-sudoapt.mount
[[ $(findmnt -n -o FSTYPE --mountpoint "$mount_dir") == ext4 ]] || die 'Mounted filesystem is not ext4.'
source_device=$(findmnt -n -o SOURCE --mountpoint "$mount_dir")
[[ $source_device == /dev/loop* ]] || die 'Cache mount is not backed by a loop device.'
[[ $(losetup --noheadings --output BACK-FILE "$source_device" | xargs) == "$image" ]] || die 'Mounted cache is not backed by the expected image.'
(( $(stat -c %b "$image") * 512 >= 1073741824 )) || die 'Cache backing allocation changed after mounting.'
for option in nodev nosuid noexec; do
    findmnt -n -o OPTIONS --mountpoint "$mount_dir" | tr ',' '\n' | grep -Fxq "$option" || die "Cache mount lacks $option."
done
install -d -m 0750 -o apt-cacher-ng -g apt-cacher-ng "$mount_dir/cache"
install -m 0640 -o root -g apt-cacher-ng "$script_dir/apt-acng.conf" "$config_dir/acng.conf"
/usr/lib/apt-cacher-ng/acngtool -c "$config_dir" cfgdump >"$backup/effective-acng-config.txt"
grep -Eq '^[[:space:]]*ForceManaged[[:space:]]*[:=][[:space:]]*1' "$backup/effective-acng-config.txt" || die 'Effective ForceManaged is not enabled.'
grep -Eq '^[[:space:]]*BindAddress[[:space:]]*[:=][[:space:]]*127\.0\.0\.1' "$backup/effective-acng-config.txt" || die 'Effective bind address is not loopback.'

# The package cron reads a different config directory; replace its scheduling
# with the explicitly configured systemd maintenance timer below.
default_file=/etc/default/apt-cacher-ng
[[ ! -L $default_file ]] || die 'Refusing a symlinked package defaults file.'
if ! grep -Fq '# SUDO private cache scheduling' "$default_file" 2>/dev/null; then
    printf '\n# SUDO private cache scheduling\nNO_CRON_RUN=yes\n' >>"$default_file"
fi
chmod 0644 "$default_file"
chown root:root "$default_file"
if [[ -L $service ]]; then systemctl unmask apt-cacher-ng.service; fi
install -m 0644 -o root -g root "$script_dir/apt-cache.service" "$service"
install -m 0644 -o root -g root "$script_dir/apt-maintenance.service" /etc/systemd/system/sudo-apt-maintenance.service
install -m 0644 -o root -g root "$script_dir/apt-maintenance.timer" /etc/systemd/system/sudo-apt-maintenance.timer
install -m 0644 -o root -g root "$script_dir/apt-logrotate.conf" /etc/logrotate.d/sudo-apt
install -m 0644 -o root -g root "$script_dir/download-logrotate.conf" /etc/logrotate.d/sudo-downloads
install -d -m 0755 -o root -g root /etc/nginx/snippets /etc/nginx/sudo-routes
install -m 0644 -o root -g root "$script_dir/apt-nginx-http.conf" /etc/nginx/conf.d/sudo-apt.conf
install -m 0644 -o root -g root "$script_dir/apt-nginx-proxy.conf" /etc/nginx/snippets/sudo-apt-proxy.conf
install -m 0644 -o root -g root "$script_dir/apt-nginx-server.conf" /etc/nginx/sudo-routes/apt.conf
nginx -t
verify_mount_units=()
if [[ $profile == mirror-development ]]; then
    generated_mount=/run/systemd/generator/srv-mirror.mount
    for directory in /run /run/systemd /run/systemd/generator; do
        [[ -d $directory && ! -L $directory && $(stat -c '%u:%g' "$directory") == 0:0 ]] \
            || die 'Unexpected generated mount directory identity.'
        (( (8#$(stat -c %a "$directory") & 0022) == 0 )) \
            || die 'Generated mount directory is writable by a non-root account.'
    done
    [[ -f $generated_mount && ! -L $generated_mount && $(stat -c '%u:%g:%a:%h' "$generated_mount") == 0:0:644:1 ]] \
        || die 'Expected a root-owned regular generated mirror mount unit.'
    verify_mount_units+=("$generated_mount")
fi
systemd-analyze verify "$service" /etc/systemd/system/var-cache-sudoapt.mount /etc/systemd/system/sudo-apt-maintenance.service /etc/systemd/system/sudo-apt-maintenance.timer "${verify_mount_units[@]}"
systemctl daemon-reload
exec 8>/run/lock/sudo-app-environment.lock
flock -x 8
cp -a -- /etc/sudo-mirror/app.env "$backup/app.env"
python3 - <<'PY'
import os
from pathlib import Path
import stat
import tempfile
path = Path('/etc/sudo-mirror/app.env')
with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW)) as stream:
    identity = os.fstat(stream.fileno())
    if not stat.S_ISREG(identity.st_mode) or identity.st_uid != 0:
        raise SystemExit('Application environment must be a root-owned regular file.')
    lines = [line for line in stream.read().splitlines() if line.split('=', 1)[0].strip() != 'SUDO_APT_STORAGE_REQUIRED']
descriptor, temporary = tempfile.mkstemp(prefix='.apt-storage-policy-', dir=path.parent)
try:
    with os.fdopen(descriptor, 'w') as stream:
        os.fchown(stream.fileno(), identity.st_uid, identity.st_gid)
        os.fchmod(stream.fileno(), 0o640)
        stream.write('\n'.join([*lines, 'SUDO_APT_STORAGE_REQUIRED=1']) + '\n')
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
PY
printf 'Private APT cache configured. Backup: %s\n' "$backup"
printf 'Nginx routes are staged under sudo-routes. Validate the application server include with nginx -t, then reload centrally.\n'
if [[ $mode == --configure ]]; then
    systemctl disable apt-cacher-ng.service sudo-apt-maintenance.timer
    printf 'APT configured with its daemon and maintenance timer stopped and disabled.\n'
else
    activate_apt
fi
