#!/usr/bin/env bash
# Restore a backup made by backup.sh.
#   deploy/restore.sh --test FILE   prove that FILE can be restored; nothing changes for users
#   deploy/restore.sh FILE          replace all current data with FILE (asks first; --yes does not ask)
set -euo pipefail
START=$PWD
cd "$(dirname "$0")/.."
dc() { ${OPENMFA_COMPOSE:-docker compose} "$@"; }
psql_() { dc exec -T db psql -q -v ON_ERROR_STOP=1 -U openmfa "$@"; }
usage() { sed -n '2,4s/^# \{0,1\}//p' "$0"; exit 2; }

mode=restore yes=0 file=
for a in "$@"; do
  case "$a" in
    --test) mode="test" ;;
    --yes) yes=1 ;;
    -*) usage ;;
    *) [ -z "$file" ] || usage; file=$a ;;
  esac
done
[ -n "$file" ] || usage
case "$file" in /*) ;; *) file=$START/$file ;; esac
[ -f "$file" ] || { echo "No such file: $file"; exit 1; }
gzip -t "$file" 2>/dev/null || { echo "$file is damaged or not a .sql.gz file."; exit 1; }
gzip -dc "$file" | tail -20 | grep "PostgreSQL database dump complete" >/dev/null || { echo "$file is not a complete backup."; exit 1; }

if [ "$mode" = test ]; then
  scratch=openmfa_restore_test
  trap 'psql_ postgres -c "drop database if exists $scratch" >/dev/null 2>&1 || true' EXIT
  psql_ postgres -c "set client_min_messages = warning" -c "drop database if exists $scratch" -c "create database $scratch"
  gzip -dc "$file" | psql_ -1 "$scratch" >/dev/null
  users=$(psql_ "$scratch" -At -c "select count(*) from users")
  staff=$(psql_ "$scratch" -At -c "select count(*) from staff_users")
  # The same key check a real restore ends with, on the restored copy
  dc exec -T openmfa sh -c 'OPENMFA_DATABASE_URL="${OPENMFA_DATABASE_URL%/*}/'"$scratch"'" python -m app.cli verify-key'
  dc exec -T openmfa python -m app.cli mark restore-test >/dev/null
  echo "The backup can be restored: $users users, $staff staff accounts."
  exit 0
fi

if [ "$yes" = 0 ]; then
  echo "This replaces ALL current OpenMFA data with $(basename "$file")."
  echo "Nobody can sign in until it is done. The current data is saved to backups/ first."
  printf 'Type "restore" to go on: '
  read -r answer
  [ "$answer" = restore ] || { echo "Nothing was changed."; exit 1; }
fi
dc up -d --wait db >/dev/null 2>&1
saved=$(OPENMFA_BACKUP_KEEP=0 deploy/backup.sh 2>/dev/null | grep '\.sql\.gz$') || { echo "Could not save the current data, so nothing was changed."; exit 1; }
echo "Current data saved to $saved"

# Only what is running now is stopped, and started again afterwards
restart() { # also after Ctrl-C: an unfinished restore is undone by the database, and sign-ins must come back
  # shellcheck disable=SC2086
  dc up -d --wait openmfa $running >/dev/null 2>&1
}
running=$(dc ps --services --status running | grep -E '^(openmfa|ldap-proxy)$' || true)
trap 'echo "Interrupted. Starting OpenMFA again with the data from before."; restart; exit 130' INT TERM
# shellcheck disable=SC2086
[ -z "$running" ] || dc stop $running >/dev/null 2>&1
# One transaction: if anything fails, the current data stays
if { echo 'set client_min_messages = warning; drop schema public cascade; create schema public;'; gzip -dc "$file"; } | psql_ -1 openmfa >/dev/null; then rc=0; else rc=1; fi
trap - INT TERM
restart || { echo "OpenMFA did not start. Look at: docker compose logs openmfa"; exit 1; }
[ "$rc" = 0 ] || { echo "The restore failed and was undone. The data from before is still in place."; exit 1; }
dc exec -T openmfa python -m app.cli verify-key || { echo "Put the old OPENMFA_SECRET_KEY into .env and run: docker compose up -d"; exit 1; }
echo "Restored $(basename "$file")."
