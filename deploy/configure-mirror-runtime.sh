#!/usr/bin/env bash
# Managed by SUDO mirror runtime. Stage infrastructure, then activate a released app.
set -Eeuo pipefail
umask 027
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
mode=${1:-}; shift || true
[[ $mode == --apply || $mode == --activate ]] || die 'Usage: configure-mirror-runtime.sh --apply|--activate [--profile production|mirror-development|development|ci-reduced] [--commit SHA]'
profile=development commit=''
while (($#)); do
    case "$1" in
        --profile|--commit)
            (($# >= 2)) || die 'Missing profile option value.'
            if [[ $1 == --profile ]]; then profile=$2; else commit=$2; fi
            shift 2 ;;
        *) die 'Unknown profile option.' ;;
    esac
done
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
guard=(--profile "$profile")
[[ -z $commit ]] || guard+=(--commit "$commit")
profile_json=$(python3 "$source_dir/runtime_profile.py" "${guard[@]}")
command -v setfacl >/dev/null || die 'Missing prerequisite: setfacl (install the acl package).'
size=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["iso_size_bytes"])' "$profile_json")
physical=0
[[ $profile != mirror-development && $profile != production ]] || physical=1
physical_args=()
[[ -z $commit ]] || physical_args+=(--commit "$commit")
if ((physical)); then
    for path in /srv/mirror /srv/mirror/staging /srv/mirror/published /var/log/sudo-downloads; do
        [[ ! -L $path ]] || die "Refusing storage symlink: $path"
    done
fi
[[ -f /etc/sudo-mirror/app.env && ! -L /etc/sudo-mirror/app.env ]] || die 'Configure the application environment before mirror storage.'
if [[ $profile == production ]]; then
    python3 "$source_dir/production_storage.py" --verify
    [[ -f /etc/sudo-mirror/iso.toml && ! -L /etc/sudo-mirror/iso.toml ]] || die 'Install the production ISO policy before runtime provisioning.'
    cmp -s "$source_dir/iso-production.toml" /etc/sudo-mirror/iso.toml || die 'Production ISO policy differs from the reviewed initial selection and budget.'
fi
exec 9>/run/lock/sudo-mirror-runtime.lock
flock -n 9 || die 'Another runtime configuration is running.'
names=(sudo-packages sudo-metrics sudo-iso-discovery sudo-iso-worker sudo-iso-reconcile)
mount_unit=/etc/systemd/system/srv-mirror.mount
(( ! physical )) || mount_unit=/run/systemd/generator/srv-mirror.mount
verify_runtime_units() {
    local release resolved_commit name suffix
    local units=()
    [[ -L /opt/sudo/current && -d /opt/sudo/current && -f /opt/sudo/current/.venv/bin/python && -x /opt/sudo/current/.venv/bin/python ]] \
        || die 'A managed current release with an executable Python environment is required.'
    release=$(readlink -e /opt/sudo/current)
    [[ $release =~ ^/opt/sudo/releases/[0-9a-f]{40}$ ]] || die 'Unexpected current release target.'
    resolved_commit=${release##*/}
    [[ -z $commit || $commit == "$resolved_commit" ]] || die 'Current release differs from the requested commit.'
    python3 "$source_dir/runtime_profile.py" --profile "$profile" --commit "$resolved_commit" >/dev/null
    for name in "${names[@]}"; do
        for suffix in service timer; do units+=("/etc/systemd/system/$name.$suffix"); done
    done
    systemd-analyze verify "${units[@]}" "$mount_unit"
}
if [[ $mode == --activate ]]; then
    if ((physical)); then
        python3 "$source_dir/physical_storage.py" "${physical_args[@]}"
    else
    image=/var/lib/sudo-storage/iso.ext4
    [[ -f $image && ! -L $image && $(stat -c '%u:%s' "$image") == "0:$size" ]] || die 'ISO activation image identity differs from its profile.'
    (( $(stat -c %b "$image") * 512 >= size )) || die 'ISO backing capacity is not physically reserved.'
    mountpoint -q /srv/mirror || die 'ISO storage is not mounted.'
    device=$(findmnt -n -o SOURCE --mountpoint /srv/mirror)
    [[ $(findmnt -n -o FSTYPE --mountpoint /srv/mirror) == ext4 && $device == /dev/loop* ]] || die 'ISO filesystem identity differs.'
    [[ $(losetup -n -O BACK-FILE "$device" | xargs) == "$image" ]] || die 'ISO filesystem backing mismatch.'
    for option in nodev nosuid noexec; do
        findmnt -n -o OPTIONS --mountpoint /srv/mirror | tr ',' '\n' | grep -Fxq "$option" || die "ISO mount lacks $option."
    done
    fi
    verify_runtime_units
    /opt/sudo/current/.venv/bin/python -c 'from sudo_mirror.database import SCHEMA_VERSION; assert SCHEMA_VERSION >= 3'
    curl --fail --silent --max-time 5 http://127.0.0.1:8000/readyz
    install -m 0640 -o root -g sudo-app /dev/null /etc/sudo-mirror/runtime-enabled
    systemctl start sudo-iso-reconcile.service
    if [[ $profile != ci-reduced ]]; then
        systemctl start sudo-packages.service sudo-metrics.service
        for name in "${names[@]}"; do systemctl enable --now "$name.timer"; done
    else
        printf 'CI runtime marker enabled and reconciled; samplers/workers/timers require explicit controlled execution.\n'
    fi
    printf 'Runtime activation complete. Transfer selection remains in iso.toml.\n'
    exit
fi

for suffix in timer service; do
    for name in "${names[@]}"; do
        unit=/etc/systemd/system/$name.$suffix
        [[ ! -L $unit ]] || die "Refusing unit symlink: $unit"
        if [[ -f $unit ]]; then
            grep -Fq 'Managed by SUDO mirror runtime.' "$unit" || die "Refusing unmanaged unit: $unit"
            systemctl stop "$name.$suffix"
        fi
    done
done
if ((physical)); then
    root_free=$(df --output=avail -B1 / | tail -n 1 | tr -d ' ')
    root_reserve=2147483648
    [[ $profile != production ]] || root_reserve=5368709120
    (( root_free >= root_reserve )) || die 'Root filesystem must retain its independent profile reserve.'
    for path in /srv/mirror /srv/mirror/staging /srv/mirror/published /var/log/sudo-downloads; do
        [[ ! -L $path ]] || die "Refusing storage symlink: $path"
    done
    python3 "$source_dir/physical_storage.py" --apply-options "${physical_args[@]}"
    # Reuse the UUID fstab mount; never install an ISO image or shadow its mount unit.
    mount_unit=/run/systemd/generator/srv-mirror.mount
else
image_dir=/var/lib/sudo-storage
image=$image_dir/iso.ext4
for path in "$image_dir" "$image" /srv/mirror /srv/mirror/staging /srv/mirror/published /var/log/sudo-downloads; do
    [[ ! -L $path ]] || die "Refusing storage symlink: $path"
done
install -d -m 0700 -o root -g root "$image_dir"
temporary=
cleanup() { if [[ -n $temporary && -f $temporary && $temporary == "$image_dir"/iso-new.* ]]; then rm -f -- "$temporary"; fi; }
trap cleanup EXIT
if [[ -e $image ]]; then
    [[ -f $image && $(stat -c %u "$image") == 0 && $(stat -c %s "$image") == "$size" ]] || die 'Existing ISO image identity differs; refusing resize or format.'
    [[ $(blkid -p -s TYPE -o value "$image") == ext4 && $(blkid -p -s LABEL -o value "$image") == sudoiso ]] || die 'Existing image label/type differs.'
else
    ! mountpoint -q /srv/mirror || die 'An unexpected filesystem occupies the ISO mountpoint.'
    if [[ -d /srv/mirror ]]; then
        [[ -z $(find /srv/mirror -mindepth 1 -type f -print -quit) ]] || die 'Existing mirror files require an explicit migration.'
        [[ -z $(find /srv/mirror -mindepth 1 ! -type d -print -quit) ]] || die 'Unexpected mirror content cannot be hidden.'
    fi
    free_bytes=$(df --output=avail -B1 "$image_dir" | tail -n 1 | tr -d ' ')
    initial_reserve=5368709120
    [[ $profile != ci-reduced ]] || initial_reserve=2147483648
    (( free_bytes >= size + initial_reserve )) || die 'ISO allocation would consume the selected profile initial reserve.'
    temporary=$(mktemp "$image_dir/iso-new.XXXXXX")
    chmod 0600 "$temporary"
    fallocate -l "$size" "$temporary"
    # Lazy inode zeroing after loop mount can punch holes in a reserved file.
    mkfs.ext4 -F -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 -m 0 -L sudoiso "$temporary"
    ln -- "$temporary" "$image"
    rm -- "$temporary"
    temporary=
fi
chmod 0600 "$image"
allocated=$(( $(stat -c %b "$image") * 512 ))
missing=$(( size > allocated ? size - allocated : 0 ))
free_bytes=$(df --output=avail -B1 "$image_dir" | tail -n 1 | tr -d ' ')
(( free_bytes >= missing + 2147483648 )) || die 'ISO backing allocation would consume the 2 GiB system reserve.'
fallocate -l "$size" "$image"
if ! mountpoint -q /srv/mirror; then
    # Existing empty directories are retained underneath, but neither the app nor
    # Nginx can traverse them if the bounded filesystem disappears.
    install -d -m 0700 -o root -g root /srv/mirror
fi
mount_unit=/etc/systemd/system/srv-mirror.mount
[[ ! -L $mount_unit ]] || die 'Unexpected mount unit symlink.'
if [[ -e $mount_unit ]]; then grep -Fq 'Managed by SUDO mirror runtime.' "$mount_unit" || die 'Refusing unmanaged mount unit.'; fi
install -m 0644 "$source_dir/iso-storage.mount" "$mount_unit"
systemctl daemon-reload
systemctl enable --now srv-mirror.mount
[[ $(findmnt -n -o FSTYPE --mountpoint /srv/mirror) == ext4 ]] || die 'ISO filesystem type mismatch.'
device=$(findmnt -n -o SOURCE --mountpoint /srv/mirror)
[[ $device == /dev/loop* && $(losetup -n -O BACK-FILE "$device" | xargs) == "$image" ]] || die 'ISO filesystem backing mismatch.'
(( $(stat -c %b "$image") * 512 >= size )) || die 'ISO backing allocation changed after mounting.'
for option in nodev nosuid noexec; do findmnt -n -o OPTIONS --mountpoint /srv/mirror | tr ',' '\n' | grep -Fxq "$option" || die "ISO mount lacks $option"; done
chmod 0755 /srv/mirror
chown root:root /srv/mirror
fi
getent group sudo-publish >/dev/null || groupadd --system sudo-publish
usermod -a -G sudo-publish sudo-app
usermod -a -G sudo-publish www-data
install -d -m 2700 -o sudo-app -g sudo-publish /srv/mirror/staging
install -d -m 2750 -o sudo-app -g sudo-publish /srv/mirror/published
install -d -m 0750 -o sudo-app -g sudo-app /var/lib/sudo-mirror/iso-locks
install -d -m 0750 -o root -g sudo-app /etc/sudo-mirror
if [[ ! -e /etc/sudo-mirror/iso.toml ]]; then
    install -m 0640 -o root -g sudo-app "$source_dir/iso-development.toml" /etc/sudo-mirror/iso.toml
    if [[ $profile == ci-reduced ]]; then
        python3 - <<'PYCI'
from pathlib import Path
path = Path('/etc/sudo-mirror/iso.toml')
limits = {'max_iso_bytes': 3 * 1024**3, 'max_staging_bytes': 3 * 1024**3, 'max_published_bytes': 3 * 1024**3}
lines = []
for line in path.read_text().splitlines():
    name = line.split('=', 1)[0].strip()
    lines.append(f'{name} = {limits[name]}' if name in limits else line)
path.write_text('\n'.join(lines) + '\n')
PYCI
    fi
fi
[[ ! -L /etc/sudo-mirror/iso.toml ]] || die 'Unexpected ISO configuration symlink.'
test -s /usr/share/keyrings/debian-role-keys.pgp || die 'Install the Debian-signed debian-keyring package first.'
test -x /usr/local/bin/tunasync || die 'Install the pinned tunasync binary first.'
install -d -m 2750 -o root -g sudo-app /var/log/sudo-downloads
# Grant log reopening without adding workers to the log-reader group.
setfacl --no-mask -m u:www-data:--x /var/log/sudo-downloads
if [[ ! -e /var/log/sudo-downloads/iso.log ]]; then install -m 0640 -o www-data -g sudo-app /dev/null /var/log/sudo-downloads/iso.log; fi
[[ ! -L /var/log/sudo-downloads/iso.log ]] || die 'Unexpected download log symlink.'
for name in "${names[@]}"; do
    for suffix in service timer; do install -m 0644 "$source_dir/$name.$suffix" "/etc/systemd/system/$name.$suffix"; done
done
# The metrics collector replaces one anonymous totals file read by the private node exporter.
textfile=/var/lib/sudometrics/textfile
[[ ! -L $textfile ]] || die 'Unexpected metrics textfile symlink.'
if [[ -d $textfile ]]; then install -d -m 0775 -o root -g sudo-app "$textfile"; fi
# Recovery guests activate before their isolated fixtures or selected upstream refill.
# Keep that explicit step local; production and development retain the daily upstream fallback.
python3 - "$profile" /etc/systemd/system/sudo-iso-reconcile.service <<'PYRECONCILE'
from pathlib import Path
import sys

if sys.argv[1] == 'ci-reduced':
    path = Path(sys.argv[2])
    content = path.read_text()
    commands = [line for line in content.splitlines() if line.startswith('ExecStart=')]
    if len(commands) != 1 or commands[0].count(' --check-upstream') != 1:
        raise SystemExit('Expected exactly one upstream reconciliation command in the reviewed template.')
    content = content.replace(commands[0], commands[0].replace(' --check-upstream', '', 1))
    lines = ['Description=Reconcile local publication and durable jobs in the isolated recovery guest'
             if line.startswith('Description=') else line for line in content.splitlines()]
    path.write_text('\n'.join(lines) + '\n')
PYRECONCILE
install -m 0644 "$source_dir/iso-nginx.conf" /etc/nginx/sudo-routes/iso.conf
nginx -t
systemctl daemon-reload
systemd-analyze verify "$mount_unit"
if [[ -e /opt/sudo/current || -L /opt/sudo/current ]]; then
    verify_runtime_units
else
    printf 'No current application release exists; full runtime unit verification is deferred until activation.\n'
fi
if systemctl is-active --quiet nginx.service; then systemctl reload nginx.service; fi
exec 8>/run/lock/sudo-app-environment.lock
flock -x 8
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
    lines = [line for line in stream.read().splitlines() if line.split('=', 1)[0].strip() != 'SUDO_ISO_STORAGE_REQUIRED']
descriptor, temporary = tempfile.mkstemp(prefix='.iso-storage-policy-', dir=path.parent)
try:
    with os.fdopen(descriptor, 'w') as stream:
        os.fchown(stream.fileno(), identity.st_uid, identity.st_gid)
        os.fchmod(stream.fileno(), 0o640)
        stream.write('\n'.join([*lines, 'SUDO_ISO_STORAGE_REQUIRED=1']) + '\n')
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
PY
if [[ $profile == ci-reduced ]]; then
    for name in "${names[@]}"; do systemctl disable "$name.timer"; done
fi
printf 'Bounded ISO storage and runtime units staged. Activate explicitly after release and recovery checks.\n'
