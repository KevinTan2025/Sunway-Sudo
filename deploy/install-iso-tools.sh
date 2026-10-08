#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && ${1:-} == --apply && $# == 1 ]] || exit 2
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
python3 "$source_dir/runtime_profile.py" --profile mirror-development
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install --no-install-recommends -y debian-keyring ubuntu-keyring gpgv curl rsync acl
test -s /usr/share/keyrings/debian-role-keys.pgp
temporary=$(mktemp -d /var/tmp/sudo-iso-tools.XXXXXX)
trap 'rm -f -- "$temporary/archive.tar.gz" "$temporary/tunasync"; rmdir -- "$temporary"' EXIT
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 20 --max-time 180 --max-filesize 40000000 \
    https://github.com/tuna/tunasync/releases/download/v0.10.0/tunasync-v0.10.0-linux-amd64-bin.tar.gz \
    --output "$temporary/archive.tar.gz"
printf '%s  %s\n' a0fd99e18b9b04c1b30e610d24915ab3a1d5cfdb669358659a7719815e651411 "$temporary/archive.tar.gz" | sha256sum -c -
python3 - "$temporary" <<'PY'
from pathlib import Path, PurePosixPath
import sys, tarfile
root = Path(sys.argv[1])
with tarfile.open(root / 'archive.tar.gz') as archive:
    matches = [entry for entry in archive.getmembers() if entry.isfile() and PurePosixPath(entry.name).name == 'tunasync']
    if len(matches) != 1 or matches[0].size > 80_000_000:
        raise ValueError('Unexpected pinned release archive')
    with (root / 'tunasync').open('xb') as output:
        output.write(archive.extractfile(matches[0]).read())
PY
if [[ -e /usr/local/bin/tunasync || -L /usr/local/bin/tunasync ]]; then
    [[ ! -L /usr/local/bin/tunasync && -f /usr/local/bin/tunasync ]]
    cmp -- "$temporary/tunasync" /usr/local/bin/tunasync
else
    install -m 0755 -o root -g root "$temporary/tunasync" /usr/local/bin/tunasync
fi
/usr/local/bin/tunasync --version
sha256sum /usr/local/bin/tunasync /usr/share/keyrings/debian-role-keys.pgp /usr/share/keyrings/ubuntu-archive-keyring.gpg
