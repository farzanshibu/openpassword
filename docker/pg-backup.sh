#!/bin/sh
# Backups of an OpenPassword installation on PostgreSQL (compose.ha.yml's pg-backup service; runs in the postgres
# image, so pg_dump matches the server). See docs/self-hosting.md#backups-with-postgresql.
#
#   pg-backup.sh              take a backup every BACKUP_INTERVAL_HOURS (default 24), keeping BACKUP_KEEP (default 14)
#   pg-backup.sh now          take one backup now
#
# Each backup is one file, /backups/openpassword-pg-backup-<UTC time>.tar.gz, with:
#   openpassword.pgdump   the database (pg_dump --format=custom: one consistent snapshot, taken while the app runs)
#   server.secret         the server's key (seals two-factor secrets); from the data volume or OPENPASSWORD_SERVER_SECRET
#   files/                attachments kept on disk (none with ATTACHMENT_STORAGE=s3: back the bucket up separately)
#
# Environment: DATABASE_URL (required), BACKUP_INTERVAL_HOURS, BACKUP_KEEP (0 = keep all), DATA_DIR (default /data),
# BACKUP_DIR (default /backups).
set -eu

: "${DATABASE_URL:?DATABASE_URL is required}"
DATA_DIR=${DATA_DIR:-/data}
BACKUP_DIR=${BACKUP_DIR:-/backups}
KEEP=${BACKUP_KEEP:-14}
INTERVAL=$(awk -v h="${BACKUP_INTERVAL_HOURS:-24}" 'BEGIN { s = int(h * 3600); if (s < 360) s = 360; print s }')
umask 077

log() { printf '%s pg-backup: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

# For the app's metrics (opw_backup_age_seconds): the file scripts/backup.mjs writes, after each success.
record_success() {
  [ -d "$DATA_DIR" ] || return 0
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  printf '{"state":"ok","at":"%s","lastSuccess":"%s","lastFile":"%s"}\n' "$now" "$now" "$1" >"$DATA_DIR/backup-status.json.tmp" &&
    chmod 644 "$DATA_DIR/backup-status.json.tmp" && mv "$DATA_DIR/backup-status.json.tmp" "$DATA_DIR/backup-status.json" || true
}

backup_once() {
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  name="openpassword-pg-backup-$stamp.tar.gz"
  work=$(mktemp -d "$BACKUP_DIR/.openpassword-pg-backup-XXXXXX")
  # database first, then the attachments: an attachment deleted in between is the only kind that can be missing
  if ! pg_dump --format=custom --no-owner --no-privileges --file "$work/openpassword.pgdump" "$DATABASE_URL"; then
    rm -rf "$work"; return 1
  fi
  # the dump must be readable, and be an OpenPassword database
  if ! pg_restore --list "$work/openpassword.pgdump" | grep -q ' TABLE [^ ]* schema_version '; then
    log "the dump has no schema_version table: is DATABASE_URL the OpenPassword database?"; rm -rf "$work"; return 1
  fi
  if [ -n "${OPENPASSWORD_SERVER_SECRET:-}" ]; then
    printf '%s' "$OPENPASSWORD_SERVER_SECRET" | base64 -d >"$work/server.secret" || { rm -rf "$work"; return 1; }
  elif [ -f "$DATA_DIR/server.secret" ]; then
    cp "$DATA_DIR/server.secret" "$work/server.secret" || { rm -rf "$work"; return 1; }
  else
    log "warning: no server.secret (two-factor secrets in this backup can't be opened without it)"
  fi
  # (called from `if`, so `set -e` doesn't apply here: every step checks for itself)
  if [ -d "$DATA_DIR/files" ]; then files_ok() { cp -R "$DATA_DIR/files" "$work/files"; }; else files_ok() { mkdir "$work/files"; }; fi
  if ! files_ok || ! tar -C "$work" -czf "$BACKUP_DIR/.$name.partial" . || ! mv "$BACKUP_DIR/.$name.partial" "$BACKUP_DIR/$name"; then
    rm -rf "$work" "$BACKUP_DIR/.$name.partial"; return 1
  fi
  rm -rf "$work"
  chmod 600 "$BACKUP_DIR/$name"
  log "backup written: $name ($(du -h "$BACKUP_DIR/$name" | cut -f1))"
  record_success "$name"
  if [ "$KEEP" -gt 0 ]; then
    # newest first; names sort by time
    ls -1 "$BACKUP_DIR" | grep '^openpassword-pg-backup-.*\.tar\.gz$' | sort -r | tail -n +$((KEEP + 1)) | while read -r old; do
      rm -f "$BACKUP_DIR/$old" && log "removed old backup $old (BACKUP_KEEP=$KEEP)"
    done
  fi
}

mkdir -p "$BACKUP_DIR"
if [ "${1:-schedule}" = "now" ]; then
  backup_once
  exit
fi
log "a backup every $INTERVAL seconds into $BACKUP_DIR, keeping ${KEEP} (0 = all)"
sleep "${BACKUP_STARTUP_DELAY_SECONDS:-60}"
while :; do
  if backup_once; then
    sleep "$INTERVAL"
  else
    log "backup failed; trying again in 15 minutes"
    sleep 900
  fi
done
