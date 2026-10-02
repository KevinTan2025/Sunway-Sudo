#!/bin/sh
set -eu
# Installed root-owned as the forced command for the dedicated CI SSH key.
case "${SSH_ORIGINAL_COMMAND:-}" in
    'deploy '*) commit=${SSH_ORIGINAL_COMMAND#deploy } ;;
    *) echo 'Only deployment commands are accepted.' >&2; exit 2 ;;
esac
case "$commit" in *[!0-9a-f]*|'') exit 2;; esac
[ "${#commit}" -eq 40 ] || exit 2
exec /usr/bin/sudo -n /usr/local/sbin/sudo-deploy-release "$commit"
