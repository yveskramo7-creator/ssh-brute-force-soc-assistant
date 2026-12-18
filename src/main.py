"""Point d'entrée principal de l'assistant SOC.

Modes d'exécution :
  - Mode normal (défaut) : lecture unique du log, détection, sauvegarde
    SQLite et génération de rapport.
  - Mode --watch : surveillance temps réel du fichier de log (toutes les
    2 secondes), détection de franchissement de seuil par IP dans une
    fenêtre glissante, sauvegarde SQLite et notification webhook
    (une seule alerte par IP par fenêtre).

Les journaux applicatifs utilisent le module standard `logging` avec
horodatage UTC, compatibles journalctl/systemd.
"""

import argparse
import logging
import logging.handlers
import os
import time
from datetime import timezone, datetime

from ai_analyst import generate_offline_report, sanitize_alerts
from database import DEFAULT_DB_PATH, get_recent_alerts, init_db, save_alerts
from detector import detect_brute_force, display_alerts
from notifier import send_webhook_alert
from parser import extract_failed_logins, read_log_file


# --- Configuration du logging (UTC, journalctl compatible) ---
_LOGGER = logging.getLogger("ssh-soc-assistant")
_LOGGER.setLevel(logging.INFO)

# Handler stdout (capturé par systemd/journalctl)
_handler = logging.StreamHandler()
_handler.setLevel(logging.INFO)
_formatter = logging.Formatter(
    fmt="%(asctime)s %(levelname)s [ssh-soc-assistant] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
_formatter.converter = lambda *args: datetime.now(timezone.utc).timetuple()
_handler.setFormatter(_formatter)
_LOGGER.addHandler(_handler)
_LOGGER.propagate = False


def parse_allowlist(spec: str | None) -> set[str]:
    """Analyse une specification d'allowlist.

    Accepte soit une liste d'IP separees par des virgules, soit un chemin
    vers un fichier texte contenant une IP par ligne (lignes vides et
    lignes commencant par # ignorees).

    Args:
        spec: Chaine de specification (ex: "192.168.1.1,10.0.0.1"
            ou "/chemin/vers/allowlist.txt").

    Returns:
        Ensemble d'adresses IP a exclure.
    """
    if not spec:
        return set()

    path_spec = spec.strip()
    # Si c'est un chemin de fichier existant, le lire
    if os.path.exists(path_spec) and os.path.isfile(path_spec):
        ips: set[str] = set()
        try:
            with open(path_spec, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    ip = line.strip()
                    if ip and not ip.startswith("#"):
                        ips.add(ip)
        except OSError:
            _LOGGER.error(
                "Impossible de lire le fichier d'allowlist '%s'.", path_spec
            )
            return set()
        return ips

    # Sinon, traiter comme une liste virgule
    return {ip.strip() for ip in path_spec.split(",") if ip.strip()}


def build_alert_from_ip(
    ip: str, entries: list[dict], threshold: int
) -> dict:
    """Construit un dictionnaire d'alerte pour une adresse IP donnée."""
    attempt_count = len(entries)
    targeted_users = sorted({e["username"] for e in entries})
    # Trier par timestamp_dt si disponible, sinon prendre le premier
    sortable = [e for e in entries if e.get("timestamp_dt") is not None]
    if sortable:
        sortable.sort(key=lambda e: e["timestamp_dt"])
        first_seen = sortable[0]["timestamp"]
    else:
        first_seen = entries[0]["timestamp"]

    severity = "CRITICAL" if attempt_count >= 10 else "HIGH"

    return {
        "ip": ip,
        "attempt_count": attempt_count,
        "targeted_users": targeted_users,
        "first_seen": first_seen,
        "severity": severity,
    }


def run_normal_mode(
    file_path: str, db_path: str, threshold: int,
    window_seconds: int, allowlist: set[str],
) -> None:
    """Exécute le pipeline classique en une passe."""
    # 1. Lecture du fichier de logs
    lines = read_log_file(file_path)
    _LOGGER.info("Nombre de lignes chargees : %d", len(lines))

    # 2. Extraction des tentatives échouées
    failed_logins = extract_failed_logins(lines)
    _LOGGER.info("Tentatives d'echec detectees : %d", len(failed_logins))

    # 3. Détection de brute force sur seuil (fenetre glissante + allowlist)
    alerts = detect_brute_force(
        failed_logins,
        threshold=threshold,
        window_seconds=window_seconds,
        allowlist=allowlist,
    )

    # Affichage des alertes SOC (conservé en print pour lisibilité terminal)
    display_alerts(alerts)

    # 4. Persistance dans la base SQLite
    init_db(db_path)
    saved_count = save_alerts(alerts, db_path)
    _LOGGER.info(
        "Incidents sauvegardes dans la base SQLite : %d", saved_count
    )

    recent = get_recent_alerts(limit=5, db_path=db_path)
    _LOGGER.info("Historique recent (%d incident(s)) :", len(recent))
    if not recent:
        _LOGGER.info("  Aucun incident enregistre.")
    else:
        for row in recent:
            _LOGGER.info(
                "  id=%s | recorded_at=%s | ip=%s | echecs=%s | "
                "utilisateurs=%s | first_seen=%s | last_seen=%s | "
                "severite=%s",
                row["id"], row["recorded_at"], row["source_ip"],
                row["attempt_count"], row["targeted_users"],
                row["first_seen"], row["last_seen"], row["severity"],
            )

    # 5. Couche assistant IA SOC (ou hors-ligne)
    sanitized_alerts = sanitize_alerts(alerts)
    anonymized_ips = [entry["ip"] for entry in sanitized_alerts]
    _LOGGER.info(
        "IPs anonymisees envoyees a l'API IA : %s", anonymized_ips
    )

    report = generate_offline_report(sanitized_alerts)
    _LOGGER.info("Rapport SOC :\n%s", report)


def run_watch_mode(
    file_path: str, db_path: str, threshold: int,
    window_seconds: int, allowlist: set[str],
) -> None:
    """Surveille le fichier de log en continu (temps réel).

    Relit le fichier toutes les 2 secondes, détecte les nouvelles lignes,
    et déclenche une alerte dès qu'une IP dépasse le seuil dans la fenêtre
    glissante. Une seule notification est émise par IP par fenêtre glissante;
    une IP peut être ré-alertée après expiration de la fenêtre.

    Détecte la rotation/troncature du fichier (comparaison inode et taille)
    pour rouvrir proprement si auth.log tourne.

    Les incidents sont sauvegardés dans SQLite et un webhook est appelé
    si SOC_WEBHOOK_URL est définie.
    """
    init_db(db_path)

    notified_ips: set[str] = set()

    # Suivi de l'état du fichier pour détection de rotation/troncature
    previous_inode: int | None = None
    previous_size: int | None = None

    _LOGGER.info(
        "Surveillance de %s (seuil=%s, fenêtre=%ss, toutes les 2s)",
        file_path, threshold, window_seconds,
    )
    _LOGGER.info("Ctrl+C pour arreter.")

    try:
        while True:
            # --- Détection de rotation / troncature du fichier ---
            try:
                stat = os.stat(file_path)
                current_inode = stat.st_ino
                current_size = stat.st_size
            except FileNotFoundError:
                _LOGGER.warning(
                    "Fichier %s introuvable. Nouvel essai dans 2s...",
                    file_path,
                )
                time.sleep(2)
                continue
            except PermissionError:
                _LOGGER.error(
                    "Permission de lecture refusée pour %s.", file_path
                )
                return

            rotated = False
            if previous_inode is not None and current_inode != previous_inode:
                rotated = True
                _LOGGER.info(
                    "Rotation de %s détectée (nouvel inode). Réouverture.",
                    file_path,
                )
            elif (
                previous_size is not None
                and current_size < previous_size
            ):
                rotated = True
                _LOGGER.warning("Troncature de %s détectée.", file_path)

            previous_inode = current_inode
            previous_size = current_size

            # --- Lecture et analyse ---
            lines = read_log_file(file_path)
            failed_logins = extract_failed_logins(lines)

            # Détection avec fenêtre glissante et allowlist
            alerts = detect_brute_force(
                failed_logins,
                threshold=threshold,
                window_seconds=window_seconds,
                allowlist=allowlist,
            )

            for alert in alerts:
                ip = alert["ip"]

                # Si l'IP n'est plus au-dessus du seuil, la retirer
                # des notifiées pour permettre une ré-alerte ultérieure
                if ip not in notified_ips:
                    # Sauvegarde SQLite
                    saved = save_alerts([alert], db_path)

                    # Rapport SOC (hors-ligne ou API NVIDIA selon la clé)
                    sanitized = sanitize_alerts([alert])
                    report = generate_offline_report(sanitized)

                    # Affichage alerte temps réel
                    _LOGGER.warning(
                        "ALERTE TEMPS REEL ip=%s echecs=%s "
                        "utilisateurs=%s severite=%s sauvegarde_sqlite=%s",
                        alert["ip"], alert["attempt_count"],
                        ", ".join(alert["targeted_users"]),
                        alert["severity"], saved,
                    )

                    # Notification webhook
                    send_webhook_alert(alert, report)

                    notified_ips.add(ip)

            # Nettoyer les IP qui ne dépassent plus le seuil
            # (permet la ré-alerte après expiration de la fenêtre)
            current_alert_ips = {a["ip"] for a in alerts}
            notified_ips = notified_ips.intersection(current_alert_ips)

            if rotated:
                # Après une rotation, réinitialiser les IP notifiées
                # car le fichier a changé
                notified_ips = set()

            time.sleep(2)

    except KeyboardInterrupt:
        _LOGGER.info("Arret de la surveillance.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Assistant SOC de détection de brute-force SSH"
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Surveille le fichier de log en temps réel (toutes les 2s)",
    )
    parser.add_argument(
        "--file",
        default="data/sample_auth.log",
        help="Chemin vers le fichier de logs (défaut: data/sample_auth.log)",
    )
    parser.add_argument(
        "--db",
        default=DEFAULT_DB_PATH,
        help=f"Chemin vers la base SQLite (défaut: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Seuil de détection brute-force (défaut: 5)",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=300,
        help="Fenêtre de temps glissante en secondes (défaut: 300 = 5 min)",
    )
    parser.add_argument(
        "--allowlist",
        default=None,
        help=(
            "Liste d'IP exclues (séparées par des virgules) ou chemin "
            "vers un fichier texte (une IP par ligne)."
        ),
    )

    args = parser.parse_args()

    allowlist = parse_allowlist(args.allowlist)
    if allowlist:
        _LOGGER.info(
            "Allowlist activee : %d IP exclue(s)", len(allowlist)
        )

    if args.watch:
        run_watch_mode(
            args.file, args.db, args.threshold, args.window, allowlist
        )
    else:
        run_normal_mode(
            args.file, args.db, args.threshold, args.window, allowlist
        )


if __name__ == "__main__":
    main()
