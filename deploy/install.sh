#!/usr/bin/env bash
###############################################################################
# install.sh - Installation de ssh-brute-force-soc-assistant sur Linux
#
# Copie le projet dans /opt/ssh-brute-force-soc-assistant, crée les
# répertoires persistants, installe le service systemd et le fichier env.
#
# Utilisez --dry-run pour afficher les actions sans les exécuter.
###############################################################################

set -euo pipefail

DRY_RUN=0
INSTALL_PREFIX="/opt"
PROJECT_NAME="ssh-brute-force-soc-assistant"
PROJECT_DIR="${INSTALL_PREFIX}/${PROJECT_NAME}"
VAR_LIB_DIR="/var/lib/ssh-soc-assistant"
ETC_DIR="/etc/ssh-soc-assistant"
ENV_FILE="${ETC_DIR}/env"
SERVICE_FILE="deploy/ssh-soc-assistant.service"
SYSTEMD_DIR="/etc/systemd/system"

# --- Analyse des arguments ---
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --help|-h)
            echo "Usage: $0 [--dry-run] [--help]"
            echo "  --dry-run   Affiche les actions sans les exécuter"
            exit 0
            ;;
        *)
            echo "Argument inconnu: $arg" >&2
            exit 1
            ;;
    esac
done

# --- Fonction d'exécution (respecte --dry-run) ---
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] $*"
    else
        echo "[+] $*"
        "$@"
    fi
}

echo "=== Installation de ${PROJECT_NAME} ==="
if [ "$DRY_RUN" -eq 1 ]; then
    echo "Mode DRY-RUN activé (aucune modification)"
fi
echo

# 1. Vérifier que nous sommes dans le répertoire du projet
if [ ! -f "src/main.py" ]; then
    echo "ERREUR: ce script doit être exécuté depuis la racine du projet." >&2
    exit 1
fi

# 2. Copier le projet dans /opt
run mkdir -p "${INSTALL_PREFIX}"
run cp -a . "${PROJECT_DIR}/"
run chmod -R a+rX "${PROJECT_DIR}"
run chmod a+x "${PROJECT_DIR}/deploy/install.sh" "${PROJECT_DIR}/deploy/backup_db.sh"

# 3. Créer les répertoires persistants avec permissions restrictives
run mkdir -p "${VAR_LIB_DIR}"
run mkdir -p "${ETC_DIR}"
run chmod 750 "${VAR_LIB_DIR}"
run chmod 750 "${ETC_DIR}"

# 4. Installer le fichier d'environnement (exemple, à adapter manuellement)
if [ ! -f "${ENV_FILE}" ]; then
    run cp .env.example "${ENV_FILE}"
    run chmod 600 "${ENV_FILE}"
    echo "    -> Fichier env créé: ${ENV_FILE} (à adapter avec vos vrais paramètres)"
else
    echo "[i] Fichier env existant conservé: ${ENV_FILE}"
fi

# 5. Créer l'utilisateur système soc-assistant (si absent)
if ! id "soc-assistant" >/dev/null 2>&1; then
    run useradd --system --no-create-home --shell /usr/sbin/nologin \
        --comment "SSH Brute-Force SOC Assistant" soc-assistant
else
    echo "[i] Utilisateur soc-assistant déjà présent"
fi

# 6. Permissions sur le répertoire de données (groupe adm pour lire /var/log)
run chown -R soc-assistant:adm "${VAR_LIB_DIR}"
run chmod 770 "${VAR_LIB_DIR}"

# 7. Installer le service systemd
run cp "${SERVICE_FILE}" "${SYSTEMD_DIR}/ssh-soc-assistant.service"
run chmod 644 "${SYSTEMD_DIR}/ssh-soc-assistant.service"

# 8. Recharger systemd et activer le service (non-démarré par défaut)
if [ "$DRY_RUN" -eq 0 ]; then
    systemctl daemon-reload
    systemctl enable ssh-soc-assistant.service || true
    echo
    echo "=== Installation terminée ==="
    echo "Étapes suivantes :"
    echo "  1. Adapter ${ENV_FILE} avec vos paramètres (SOC_WEBHOOK_URL, etc.)"
    echo "  2. Démarrer le service : systemctl start ssh-soc-assistant"
    echo "  3. Vérifier les logs : journalctl -u ssh-soc-assistant -f"
else
    echo
    echo "=== DRY-RUN terminé (aucune modification effectuée) ==="
fi
