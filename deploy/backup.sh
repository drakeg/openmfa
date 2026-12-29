#!/usr/bin/env bash
# Back up the OpenMFA database.   deploy/backup.sh [folder]   (default: backups)
# For cron: 15 2 * * * /opt/openmfa/deploy/backup.sh /srv/backups
# Keeps every file; delete old ones yourself, or set OPENMFA_BACKUP_KEEP=30 to keep the newest 30 in that folder.
set -euo pipefail
START=$PWD
cd "$(dirname "$0")/.."
dc() { ${OPENMFA_COMPOSE:-docker compose} "$@"; }

dir=${1:-backups}
case "$dir" in /*) ;; *) [ $# -gt 0 ] && dir=$START/$dir || dir=$PWD/$dir ;; esac
umask 077  # it holds password hashes and encrypted secrets
mkdir -p "$dir"
file=$dir/openmfa-$(date +%Y%m%d-%H%M%S).sql.gz
trap 'rm -f "$file.part"' EXIT

dc exec -T db pg_dump -U openmfa --no-owner openmfa | gzip > "$file.part"
# pg_dump writes this line last, so a dump that was cut off is noticed now and not on the day it is needed
gzip -dc "$file.part" | tail -20 | grep "PostgreSQL database dump complete" >/dev/null || { echo "The backup is incomplete. Nothing was kept."; exit 1; }
mv "$file.part" "$file"
dc exec -T openmfa python -m app.cli mark backup >/dev/null || echo "Note: the backup is fine, but the admin console could not be told about it."

keep=${OPENMFA_BACKUP_KEEP:-0}
case "$keep" in *[!0-9]*) echo "OPENMFA_BACKUP_KEEP must be a number"; exit 2 ;; esac
if [ "$keep" -gt 0 ]; then
  # The names sort by time
  find "$dir" -maxdepth 1 -type f -name 'openmfa-[0-9]*-[0-9]*.sql.gz' | sort -r | tail -n "+$((keep + 1))" | while IFS= read -r old; do rm -f "$old"; done
fi
echo "$file"
echo "Keep a copy on another machine, and OPENMFA_SECRET_KEY from .env somewhere safe: without that key a backup is useless." >&2
