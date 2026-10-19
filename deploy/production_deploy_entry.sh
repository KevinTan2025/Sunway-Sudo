#!/bin/sh
set -eu
# Install root-owned as /usr/local/sbin/sudo-production-deploy-entry.
# The dedicated production deployment key is restricted to this forced command.
case "${SSH_ORIGINAL_COMMAND:-}" in
    'deploy '*) commit=${SSH_ORIGINAL_COMMAND#deploy } ;;
    *) echo 'Only deployment commands are accepted.' >&2; exit 2 ;;
esac
case "$commit" in *[!0-9a-f]*|'') exit 2;; esac
[ "${#commit}" -eq 40 ] || exit 2
exec /usr/bin/sudo -n /usr/local/sbin/sudo-deploy-production-release "$commit"
