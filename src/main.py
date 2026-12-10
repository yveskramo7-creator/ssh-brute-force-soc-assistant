"""Point d'entrée principal de l'assistant SOC.

Modes d'exécution :
  - Mode normal (défaut) : lecture unique du log, détection, sauvegarde
    SQLite et génération de rapport.
  - Mode --watch : surveillance temps réel du fichier de log toutes les
    2 secondes, détection de franchissement de seuil par IP, sauvegarde
    SQLite et notification webhook (une seule alerte par IP).
"""

import argparse
import time

from ai_analyst import generate_offline_report, sanitize_alerts
from database import DEFAULT_DB_PATH, get_recent_alerts, init_db, save_alerts
from detector import detect_brute_force, display_alerts
from notifier import send_webhook_alert
from parser import extract_failed_logins, read_log_file


def run_normal_mode(file_path: str, db_path: str) -> None:
    """Exécute le pipeline classique en une passe."""
    # 1. Lecture du fichier de logs
    lines = read_log_file(file_path)
    print(f"Nombre de lignes chargees : {len(lines)}\n")

    # 2. Extraction des tentatives échouées
    failed_logins = extract_failed_logins(lines)
    print(f"Tentatives d'echec detectees : {len(failed_logins)}\n")

    # 3. Détection de brute force sur seuil
    alerts = detect_brute_force(failed_logins, threshold=5)

    # Affichage des alertes SOC
    display_alerts(alerts)

    # 4. Persistance dans la base SQLite
    init_db(db_path)
    saved_count = save_alerts(alerts, db_path)
    print(f"\nIncidents sauvegardes dans la base SQLite : {saved_count}")

    recent = get_recent_alerts(limit=5, db_path=db_path)
    print(f"\nHistorique recent ({len(recent)} incident(s)) :")
    if not recent:
        print("  Aucun incident enregistre.")
    else:
        for row in recent:
            print(
                f"  id={row['id']} | recorded_at={row['recorded_at']} | "
                f"ip={row['source_ip']} | echecs={row['attempt_count']} | "
                f"utilisateurs={row['targeted_users']} | "
                f"first_seen={row['first_seen']} | last_seen={row['last_seen']} | "
                f"severite={row['severity']}"
            )

    # 5. Couche assistant IA SOC (ou hors-ligne)
    sanitized_alerts = sanitize_alerts(alerts)
    anonymized_ips = [entry["ip"] for entry in sanitized_alerts]
    print(f"\nIPs anonymisees envoyees a l'API IA : {anonymized_ips}")

    report = generate_offline_report(sanitized_alerts)
    print("\nRapport SOC :")
    print(report)


def build_alert_from_ip(
    ip: str, entries: list[dict], threshold: int
) -> dict:
    """Construit un dictionnaire d'alerte pour une adresse IP donnée."""
    attempt_count = len(entries)
    targeted_users = sorted({e["username"] for e in entries})
    first_seen = entries[0]["timestamp"]
    severity = "CRITICAL" if attempt_count >= 10 else "HIGH"

    return {
        "ip": ip,
        "attempt_count": attempt_count,
        "targeted_users": targeted_users,
        "first_seen": first_seen,
        "severity": severity,
    }


def run_watch_mode(file_path: str, db_path: str, threshold: int = 5) -> None:
    """Surveille le fichier de log en continu (temps réel).

    Relit le fichier toutes les 2 secondes, détecte les nouvelles lignes,
    et déclenche une alerte dès qu'une IP dépasse le seuil. Une seule
    notification est émise par IP. Les incidents sont sauvegardés dans
    SQLite et un webhook est appelé si SOC_WEBHOOK_URL est définie.
    """
    init_db(db_path)

    notified_ips: set[str] = set()

    # État initial : compter les échecs existants par IP pour ne pas
    # re-notifier les IP déjà au-dessus du seuil au démarrage du watch.
    lines = read_log_file(file_path)
    failed_logins = extract_failed_logins(lines)
    counts_by_ip: dict[str, int] = {}
    entries_by_ip: dict[str, list[dict]] = {}
    for entry in failed_logins:
        ip = entry["ip"]
        counts_by_ip[ip] = counts_by_ip.get(ip, 0) + 1
        entries_by_ip.setdefault(ip, []).append(entry)

    for ip, count in counts_by_ip.items():
        if count > threshold:
            notified_ips.add(ip)

    print(
        f"[WATCH] Surveillance de {file_path} (seuil={threshold}, toutes les 2s)",
        flush=True,
    )
    print("[WATCH] Ctrl+C pour arreter.\n", flush=True)

    try:
        while True:
            time.sleep(2)

            lines = read_log_file(file_path)
            failed_logins = extract_failed_logins(lines)

            # Recompte depuis le début (simple et fiable)
            counts_by_ip = {}
            entries_by_ip = {}
            for entry in failed_logins:
                ip = entry["ip"]
                counts_by_ip[ip] = counts_by_ip.get(ip, 0) + 1
                entries_by_ip.setdefault(ip, []).append(entry)

            for ip, count in counts_by_ip.items():
                if count <= threshold or ip in notified_ips:
                    continue

                # Seuil franchi pour la première fois par cette IP
                alert = build_alert_from_ip(
                    ip, entries_by_ip[ip], threshold
                )

                # Sauvegarde SQLite
                saved = save_alerts([alert], db_path)

                # Rapport SOC (hors-ligne ou API NVIDIA selon la clé)
                sanitized = sanitize_alerts([alert])
                report = generate_offline_report(sanitized)

                # Affichage alerte temps réel
                print(
                    f"\n[ALERTE TEMPS REEL] IP={alert['ip']} | "
                    f"echecs={alert['attempt_count']} | "
                    f"utilisateurs={', '.join(alert['targeted_users'])} | "
                    f"severite={alert['severity']} | "
                    f"sauvegarde SQLite={saved} incident(s)",
                    flush=True,
                )

                # Notification webhook
                send_webhook_alert(alert, report)

                notified_ips.add(ip)

    except KeyboardInterrupt:
        print("\n[WATCH] Arret de la surveillance.")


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

    args = parser.parse_args()

    if args.watch:
        run_watch_mode(args.file, args.db, args.threshold)
    else:
        run_normal_mode(args.file, args.db)


if __name__ == "__main__":
    main()
