#!/bin/sh
# Install root:root 0750 as /etc/letsencrypt/renewal-hooks/deploy/sudo-production.
# A future application site is preserved: only validated certificate reloads occur.
set -eu

if [ "${RENEWED_LINEAGE:-}" != /etc/letsencrypt/live/sudo.kevin.moe ]; then
    exit 0
fi

/usr/sbin/nginx -t
/usr/bin/systemctl reload nginx
