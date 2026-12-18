#!/usr/bin/env bash
###############################################################################
# backup_db.sh - Sauvegarde à chaud de la base SQLite du SOC assistant
#
# Utilise python3 avec sqlite3.Connection.backup pour une copie propre sans
# corrompre la base. Conserve les 7 dernières sauvegardes horodatées (UTC).
###############################################################################

set -euo pipefail

# --- Configuration (surchargeable par variables d'environnement) ---
DB_PATH="${DB_PATH:-/var/lib/ssh-soc-assistant/soc_alerts.db}"
BACKUP_DIR="${BACKUP_DIR:-/var/lib/ssh-soc-assistant/backups}"
RETENTION="${RETENTION:-7}"  # nombre de sauvegardes à conserver

mkdir -p "$BACKUP_DIR"

TIMESTAMP_UTC=$(date -u +"%Y%m%dT%H%M%SZ")
BACKUP_FILE="${BACKUP_DIR}/soc_alerts_${TIMESTAMP_UTC}.db"

# Sauvegarde à chaud via python3 (sqlite3.Connection.backup)
python3 - <<PYEOF
import sqlite3
import os
import sys

db_path = os.environ.get("DB_PATH", "${DB_PATH}")
backup_file = os.environ.get("BACKUP_FILE", "${BACKUP_FILE}")

if not os.path.exists(db_path):
    print(f"ERREUR: base de données introuvable: {db_path}", file=sys.stderr)
    sys.exit(1)

source = sqlite3.connect(db_path)
dest = sqlite3.connect(backup_file)
try:
    with dest:
        source.backup(dest)
finally:
    source.close()
    dest.close()

print(f"Sauvegarde créée: {backup_file}")
PYEOF

# --- Rotation : conserver les RETENTION dernières sauvegardes ---
# Liste triée par nom (timestamp UTC => ordre chronologique)
mapfile -t BACKUPS < <(ls -1 "${BACKUP_DIR}"/soc_alerts_*.db 2>/dev/null | sort)

if [ "${#BACKUPS[@]}" -gt "$RETENTION" ]; then
    EXCESS_COUNT=$(( ${#BACKUPS[@]} - RETENTION ))
    for ((i=0; i<EXCESS_COUNT; i++)); do
        rm -f "${BACKUPS[$i]}"
        echo "Ancienne sauvegarde supprimée: ${BACKUPS[$i]}"
    done
fi

echo "Sauvegarde terminée. ${RETENTION} dernière(s) conservé(s)."
