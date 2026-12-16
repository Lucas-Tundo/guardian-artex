#!/bin/sh
# Fixes the data directory owner, then drops to the unprivileged user.
set -e
mkdir -p /var/lib/guardian
chown -R guardian:guardian /var/lib/guardian
exec runuser -u guardian -- /usr/local/bin/guardian-portal serve
