#!/bin/bash
set -euo pipefail

TMP_CONF="/tmp/rsnapshot-poc.conf"
LOG_FILE="/var/log/rsnapshot-backup.log"

cat > "$TMP_CONF" <<CONF
config_version	1.2
snapshot_root	/backup/rsnapshot/
cmd_cp	/bin/cp
cmd_rm	/bin/rm
cmd_rsync	/usr/bin/rsync
cmd_logger	/usr/bin/logger
retain	daily	7
backup	/etc/		localhost/
backup	/var/log/	localhost/
backup	/home/		localhost/
CONF

mkdir -p /backup/rsnapshot
rsnapshot -c "$TMP_CONF" configtest
rsnapshot -c "$TMP_CONF" daily

echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) Backup erfolgreich ausgeführt" >> "$LOG_FILE"
