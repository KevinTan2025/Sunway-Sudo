#!/usr/bin/env bash
# Managed by SUDO development observability. Review and apply only to the dev VPS.
set -Eeuo pipefail
umask 027
export LC_ALL=C
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
activation_phase=arguments activation_attempt=0
activation_diagnostic() {
    local result=$?
    if [[ ${mode:-} == --activate ]] && (( result != 0 )); then
        printf 'SUDO_OBSERVABILITY_DIAGNOSTIC phase=%s attempt=%s exit=%s\n' "$activation_phase" "$activation_attempt" "$result" >&2
    fi
    return "$result"
}
trap activation_diagnostic EXIT
mode=${1:-}; shift || true
[[ $mode == --apply || $mode == --configure || $mode == --activate ]] || die 'Usage: observability-bootstrap.sh --apply|--configure|--activate [--profile mirror-development|development|ci-reduced] [--commit SHA]'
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
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
guard=(--profile "$profile")
[[ -z $commit ]] || guard+=(--commit "$commit")
activation_phase=profile_guard
profile_json=$(python3 "$script_dir/runtime_profile.py" "${guard[@]}")
printf '%s\n' "$profile_json"
activation_phase=prerequisites
for command in apt-get apt-cache dpkg-query curl gpg openssl python3 flock fallocate mkfs.ext4 blkid findmnt losetup systemctl systemd-analyze; do
    command -v "$command" >/dev/null || die "Missing prerequisite: $command"
done
activation_phase=lock
config=/etc/sudo-observability
image_dir=/var/lib/sudo-storage
mount_template=observability-storage.mount
if [[ $profile == mirror-development ]]; then
    image_dir=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["storage_image_dir"])' "$profile_json")
    [[ $image_dir == /srv/mirror/.sudo-storage ]] || die 'Unexpected physical storage image directory.'
    mount_template=observability-storage-mirror.mount
    root_free=$(df --output=avail -B1 / | tail -n 1 | tr -d ' ')
    (( root_free >= 2147483648 )) || die 'Root filesystem must retain its independent 2 GiB reserve.'
    if [[ -e $image_dir || -L $image_dir ]]; then
        [[ -d $image_dir && ! -L $image_dir && $(stat -c '%U:%G:%a' "$image_dir") == root:root:700 ]] || die 'Existing image directory is not root-private.'
    fi
fi
image=$image_dir/metrics.ext4
mount_dir=/var/lib/sudometrics
marker='Managed by SUDO development observability'
if [[ $profile == mirror-development ]]; then
    for path in "$config" "$config/secrets" "$image_dir" "$image" "$mount_dir"; do
        [[ ! -L $path ]] || die 'Refusing a symlink before monitoring configuration writes.'
    done
fi
exec 9>/run/lock/sudo-observability-bootstrap.lock
flock -n 9 || die 'Another observability bootstrap is running.'
grafana_version=13.2.3
units=(prometheus.service prometheus-node-exporter.service grafana-server.service)
activate_observability() {
    activation_phase=storage
    for path in "$config" "$config/secrets" "$image_dir" "$image" "$mount_dir"; do
        [[ ! -L $path ]] || die 'Monitoring activation refuses symbolic-link paths.'
    done
    [[ $(stat -c '%U:%G:%a' "$config/secrets") == root:root:700 ]] || die 'Invalid Grafana secret directory.'
    [[ -f $image && $(stat -c '%u:%s' "$image") == 0:536870912 ]] || die 'Metrics image identity differs.'
    (( $(stat -c %b "$image") * 512 >= 536870912 )) || die 'Metrics image is not physically reserved.'
    [[ -f $config/.managed && ! -L $config/.managed ]] && grep -Fxq "$marker" "$config/.managed" || die 'Managed monitoring configuration is missing.'
    [[ $(findmnt -n -o FSTYPE --mountpoint "$mount_dir") == ext4 ]] || die 'Metrics filesystem is not mounted.'
    local device name path
    device=$(findmnt -n -o SOURCE --mountpoint "$mount_dir")
    [[ $device == /dev/loop* && $(losetup -n -O BACK-FILE "$device" | xargs) == "$image" ]] || die 'Metrics filesystem backing mismatch.'
    for option in nodev nosuid noexec; do
        findmnt -n -o OPTIONS --mountpoint "$mount_dir" | tr ',' '\n' | grep -Fxq "$option" || die "Metrics mount lacks $option."
    done
    activation_phase=credentials
    for name in grafana-admin-password grafana-secret-key; do
        path=$config/secrets/$name
        [[ -f $path && ! -L $path && $(stat -c '%U:%G:%a' "$path") == root:root:600 ]] || die 'Invalid restored Grafana credentials.'
        [[ $(wc -c <"$path") == 65 ]] && grep -Eq '^[0-9a-f]{64}$' "$path" || die 'Invalid Grafana credential format.'
    done
    activation_phase=units
    cmp -s "$script_dir/observability-prometheus.service" /etc/systemd/system/prometheus.service || die 'Prometheus unit differs from reviewed source.'
    cmp -s "$script_dir/observability-node-exporter.service" /etc/systemd/system/prometheus-node-exporter.service || die 'Exporter unit differs from reviewed source.'
    cmp -s "$script_dir/observability-grafana.service" /etc/systemd/system/grafana-server.service || die 'Grafana unit differs from reviewed source.'
    activation_phase=prometheus_config
    /usr/bin/promtool check config "$config/prometheus.yml"
    activation_phase=service_start
    systemctl enable --now "${units[@]}"
    activation_phase=http_readiness
    # Zero means no shell retry loop; the resident helper reports actual counts
    # separately for each endpoint within its common 180-second deadline.
    activation_attempt=0
    python3 "$script_dir/observability_readiness.py"
    activation_phase=listeners
    python3 - <<'PY'
import subprocess
lines=subprocess.run(['ss','-lntH'],capture_output=True,text=True,check=True).stdout.splitlines()
for port in (9090,9100,3000):
    addresses=[line.split()[3] for line in lines if line.split()[3].endswith(':'+str(port))]
    if addresses != ['127.0.0.1:'+str(port)]:
        raise SystemExit(f'Unexpected listener scope for monitoring port {port}')
print('All monitoring listeners are loopback-only.')
PY
    activation_phase=grafana_verification
    python3 - <<'PY'
import base64, json, pathlib, urllib.error, urllib.request
base='http://127.0.0.1:3000'
headers={'Host':'localhost:3000'}
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    opener.open(urllib.request.Request(base+'/api/search',headers=headers),timeout=10)
except urllib.error.HTTPError as error:
    if error.code != 401:
        raise SystemExit('Unexpected Grafana unauthenticated response')
else:
    raise SystemExit('Grafana unexpectedly permits unauthenticated API access')
password=pathlib.Path('/etc/sudo-observability/secrets/grafana-admin-password').read_text().strip()
headers['Authorization']='Basic '+base64.b64encode(('sudo-admin:'+password).encode()).decode()
for endpoint in ('/api/datasources/uid/sudo-prometheus','/api/dashboards/uid/sudo-development-node'):
    with opener.open(urllib.request.Request(base+endpoint,headers=headers),timeout=10) as response:
        document=json.load(response)
        if response.status != 200:
            raise SystemExit('Grafana provisioning verification failed')
print('Grafana requires login; the private datasource and node dashboard are provisioned.')
PY
    activation_phase=complete
}
if [[ $mode == --activate ]]; then
    activate_observability
    exit
fi

for path in "$config" "$image_dir" "$mount_dir" /etc/apt/keyrings/sudo-grafana.gpg /etc/apt/sources.list.d/sudo-grafana.list; do
    [[ ! -L $path ]] || die "Refusing symlink: $path"
done
if [[ -d $config ]]; then
    [[ -f $config/.managed ]] && grep -Fxq "$marker" "$config/.managed" || die 'Refusing an unmanaged configuration directory.'
fi
for unit in "${units[@]}" var-lib-sudometrics.mount; do
    path=/etc/systemd/system/$unit
    if [[ -L $path ]]; then
        [[ $(readlink "$path") == /dev/null ]] || die "Unexpected unit symlink: $unit"
    elif [[ -e $path ]]; then
        grep -Fq "$marker" "$path" || die "Refusing unmanaged unit: $unit"
    elif systemctl is-active --quiet "$unit"; then
        die "An unmanaged service is already active: $unit"
    fi
done
[[ ! -e /etc/apt/sources.list.d/sudo-grafana.list ]] || grep -Fq "$marker" /etc/apt/sources.list.d/sudo-grafana.list || die 'Refusing an unmanaged Grafana source file.'
if [[ $profile == mirror-development && -e $image_dir ]]; then
    [[ -d $image_dir && ! -L $image_dir && $(stat -c '%U:%G:%a' "$image_dir") == root:root:700 ]] || die 'Existing image directory is not root-private.'
fi
install -d -m 0700 /root/sudo-observability-backups "$image_dir"
backup=$(mktemp -d "/root/sudo-observability-backups/$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
for path in "$config" /etc/apt/sources.list.d/sudo-grafana.list /etc/apt/keyrings/sudo-grafana.gpg; do
    if [[ -e $path ]]; then cp -a --parents -- "$path" "$backup/"; fi
done
for unit in "${units[@]}" var-lib-sudometrics.mount; do
    path=/etc/systemd/system/$unit
    if [[ -e $path || -L $path ]]; then cp -a --parents -- "$path" "$backup/"; fi
done
temporary=
units_owned=0
on_exit() {
    result=$?
    if [[ -n $temporary && -f $temporary && $temporary == "$image_dir"/metrics-new.* ]]; then rm -f -- "$temporary"; fi
    if (( result != 0 )); then
        if (( units_owned )); then systemctl stop "${units[@]}" >/dev/null 2>&1 || true; fi
        printf 'Observability setup incomplete. New services remain masked or stopped. Backup: %s\n' "$backup" >&2
    fi
}
trap on_exit EXIT

printf 'Verify the Grafana official repository signing identity.\n'
install -d -m 0755 /etc/apt/keyrings
curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 60 https://apt.grafana.com/gpg.key -o "$backup/grafana-public.asc"
install -d -m 0700 "$backup/gnupg"
fingerprints=$(gpg --batch --homedir "$backup/gnupg" --with-colons --show-keys "$backup/grafana-public.asc" 2>/dev/null | awk -F: '$1=="pub"{primary=1} $1=="fpr" && primary{print $10;primary=0}')
[[ $fingerprints == B53AE77BADB630A683046005963FA27710458545 ]] || die 'Grafana signing key changed; review the official identity before proceeding.'
gpg --batch --yes --homedir "$backup/gnupg" --dearmor --output "$backup/grafana-public.gpg" "$backup/grafana-public.asc"
install -m 0644 -o root -g root "$backup/grafana-public.gpg" /etc/apt/keyrings/sudo-grafana.gpg
printf '# %s\ndeb [arch=amd64 signed-by=/etc/apt/keyrings/sudo-grafana.gpg] https://apt.grafana.com stable main\n' "$marker" >/etc/apt/sources.list.d/sudo-grafana.list
apt-get update
prometheus_version=$(apt-cache policy prometheus | awk '/Candidate:/{print $2}')
exporter_version=$(apt-cache policy prometheus-node-exporter | awk '/Candidate:/{print $2}')
[[ -n $prometheus_version && $prometheus_version != '(none)' && -n $exporter_version && $exporter_version != '(none)' ]] || die 'Debian monitoring package candidates are unavailable.'
packages=("prometheus=$prometheus_version" "prometheus-node-exporter=$exporter_version" "grafana=$grafana_version")
apt-cache policy prometheus prometheus-node-exporter grafana >"$backup/package-policy.txt"
apt-get --simulate --no-install-recommends install "${packages[@]}" >"$backup/install-plan.txt"
! grep -q '^Remv ' "$backup/install-plan.txt" || die 'Install plan would remove packages.'
python3 - "$backup/install-plan.txt" "$image" "$profile" <<'PY'
import json, pathlib, re, shutil, subprocess, sys
installed = download = 0
for line in pathlib.Path(sys.argv[1]).read_text().splitlines():
    match = re.match(r'^Inst (\S+)(?: \[[^]]+\])? \((\S+)', line)
    if not match:
        continue
    result = subprocess.run(['apt-cache', 'show', f'{match[1]}={match[2]}'], check=True, text=True, capture_output=True)
    fields = dict(item.split(': ', 1) for item in result.stdout.split('\n\n')[0].splitlines() if ': ' in item and not item.startswith(' '))
    installed += int(fields['Installed-Size']) * 1024
    download += int(fields['Size'])
image = pathlib.Path(sys.argv[2])
reserve = 2 * 1024**3
image_bytes = 0 if image.exists() or sys.argv[3] == 'mirror-development' else 512 * 1024**2
required = reserve + image_bytes + installed + download + 128 * 1024**2
free = shutil.disk_usage('/').free
print(json.dumps({'free_bytes':free, 'required_peak_bytes':required, 'new_package_installed_bytes_upper_bound':installed,
                  'download_bytes_upper_bound':download, 'new_metrics_image_bytes':image_bytes, 'os_reserve_bytes':reserve}))
if free < required:
    raise SystemExit('Insufficient root space for the install peak and 2 GiB OS reserve; no monitoring package was installed.')
PY

printf 'Mask all three service units before installing packages.\n'
for unit in "${units[@]}"; do
    systemctl stop "$unit" 2>/dev/null || [[ $(systemctl show "$unit" -p LoadState --value) == not-found ]]
    path=/etc/systemd/system/$unit
    if [[ -f $path && ! -L $path ]]; then rm -- "$path"; fi
done
systemctl mask "${units[@]}"
units_owned=1
DEBIAN_FRONTEND=noninteractive apt-get --yes --no-install-recommends install "${packages[@]}"
apt-get clean
dpkg-query -W -f='${Package} ${Version}\n' prometheus prometheus-node-exporter grafana | tee "$backup/installed-versions.txt"
for command in /usr/bin/prometheus /usr/bin/promtool /usr/bin/prometheus-node-exporter /usr/share/grafana/bin/grafana; do
    [[ -x $command ]] || die "Installed binary missing: $command"
done

if [[ -e $image || -L $image ]]; then
    [[ -f $image && ! -L $image && $(stat -c %u "$image") == 0 && $(stat -c %s "$image") == 536870912 ]] || die 'Existing metrics image is not the expected root-owned 512 MiB file.'
    [[ $(blkid -p -s TYPE -o value "$image") == ext4 && $(blkid -p -s LABEL -o value "$image") == sudometrics ]] || die 'Existing image identity mismatch; no format attempted.'
else
    mountpoint -q "$mount_dir" && die 'Metrics mount is occupied without the expected image.'
    free_bytes=$(df --output=avail -B1 "$image_dir" | tail -n 1 | tr -d ' ')
    (( free_bytes >= 2684354560 )) || die 'Creating metrics storage requires 2.5 GiB free to preserve 2 GiB outside it.'
    temporary=$(mktemp "$image_dir/metrics-new.XXXXXX")
    chmod 0600 "$temporary"
    fallocate -l 536870912 "$temporary"
    # Lazy inode zeroing after loop mount can punch holes in a reserved file.
    mkfs.ext4 -F -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 -m 0 -L sudometrics "$temporary"
    # Re-reserve any holes punched by mkfs; keep size/content unchanged.
    fallocate -l 536870912 "$temporary"
    ln -- "$temporary" "$image"
    rm -- "$temporary"
    temporary=
fi
chmod 0600 "$image"
(( $(stat -c %b "$image") * 512 >= 536870912 )) || die 'Metrics image is sparse; reserve its physical blocks before starting monitoring.'
if ! mountpoint -q "$mount_dir"; then
    [[ ! -d $mount_dir || -z $(find "$mount_dir" -mindepth 1 -maxdepth 1 -print -quit) ]] || die 'Refusing to hide files beneath the metrics mount.'
    install -d -m 0555 -o root -g root "$mount_dir"
fi
install -m 0644 "$script_dir/$mount_template" /etc/systemd/system/var-lib-sudometrics.mount
systemctl daemon-reload
systemctl enable --now var-lib-sudometrics.mount
[[ $(findmnt -n -o FSTYPE --mountpoint "$mount_dir") == ext4 ]] || die 'Metrics mount is not ext4.'
device=$(findmnt -n -o SOURCE --mountpoint "$mount_dir")
[[ $device == /dev/loop* && $(losetup --noheadings --output BACK-FILE "$device" | xargs) == "$image" ]] || die 'Metrics mount uses an unexpected backing file.'
(( $(stat -c %b "$image") * 512 >= 536870912 )) || die 'Metrics backing allocation changed after mounting.'
for option in nodev nosuid noexec; do
    findmnt -n -o OPTIONS --mountpoint "$mount_dir" | tr ',' '\n' | grep -Fxq "$option" || die "Missing metrics mount option: $option"
done
free_bytes=$(df --output=avail -B1 / | tail -n 1 | tr -d ' ')
(( free_bytes >= 2147483648 )) || die 'Root filesystem is below the required 2 GiB reserve.'
install -d -m 0750 -o prometheus -g prometheus "$mount_dir/prometheus"
install -d -m 0750 -o grafana -g grafana "$mount_dir/grafana" "$mount_dir/grafana/plugins" "$mount_dir/grafana/log"
install -d -m 0775 -o root -g sudo-app "$mount_dir/textfile"
install -d -m 0755 -o root -g root "$config" "$config/provisioning" "$config/provisioning/datasources" "$config/provisioning/dashboards" "$config/dashboards"
printf '%s\n' "$marker" >"$config/.managed"
install -d -m 0700 -o root -g root "$config/secrets"
for name in grafana-admin-password grafana-secret-key; do
    path=$config/secrets/$name
    if [[ ! -e $path && ! -L $path ]]; then openssl rand -hex 32 >"$path"; fi
    [[ -f $path && ! -L $path && $(stat -c %u "$path") == 0 ]] || die 'Invalid Grafana secret file.'
    [[ $(wc -c <"$path") == 65 ]] || die 'Expected an existing 64-character generated Grafana secret.'
    chmod 0600 "$path"
done
install -m 0644 "$script_dir/observability-prometheus.yml" "$config/prometheus.yml"
install -m 0644 "$script_dir/observability-grafana.ini" "$config/grafana.ini"
install -m 0644 "$script_dir/observability-datasources.yml" "$config/provisioning/datasources/sudo.yml"
install -m 0644 "$script_dir/observability-dashboards.yml" "$config/provisioning/dashboards/sudo.yml"
install -m 0644 "$script_dir/observability-dashboard.json" "$config/dashboards/node.json"
/usr/bin/promtool check config "$config/prometheus.yml"
python3 -m json.tool "$config/dashboards/node.json" >/dev/null
systemctl unmask "${units[@]}"
install -m 0644 "$script_dir/observability-prometheus.service" /etc/systemd/system/prometheus.service
install -m 0644 "$script_dir/observability-node-exporter.service" /etc/systemd/system/prometheus-node-exporter.service
install -m 0644 "$script_dir/observability-grafana.service" /etc/systemd/system/grafana-server.service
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
systemd-analyze verify /etc/systemd/system/prometheus.service /etc/systemd/system/prometheus-node-exporter.service /etc/systemd/system/grafana-server.service /etc/systemd/system/var-lib-sudometrics.mount "${verify_mount_units[@]}"
systemctl daemon-reload
if [[ $mode == --configure ]]; then
    systemctl disable "${units[@]}"
    printf 'Monitoring configured with all three daemons stopped and disabled. Restore credentials before first activation.\n'
else
    activate_observability
fi
printf 'Private monitoring configured. Root-only Grafana credentials remain in %s/secrets; no password was printed.\n' "$config"
printf 'Backup and version evidence: %s\n' "$backup"
printf 'The 512 MiB filesystem is the hard cap. 30d/192MB TSDB retention may shorten history and does not cap WAL/head. External access and resource measurements still require acceptance.\n'
