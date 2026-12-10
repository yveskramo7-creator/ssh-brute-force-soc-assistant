"""Point d'entrée principal de l'assistant SOC.

Enchaîne la lecture du log, l'extraction des échecs de connexion, la
détection de brute force sur seuil, l'affichage des alertes SOC et la
persistence dans la base SQLite.
"""

from database import DEFAULT_DB_PATH, get_recent_alerts, init_db, save_alerts
from detector import detect_brute_force, display_alerts
from parser import extract_failed_logins, read_log_file


def main() -> None:
    file_path = "data/sample_auth.log"
    db_path = DEFAULT_DB_PATH

    # 1. Lecture du fichier de logs
    lines = read_log_file(file_path)
    print(f"Nombre de lignes chargees : {len(lines)}\n")

    # 2. Extraction des tentatives échouées
    failed_logins = extract_failed_logins(lines)
    print(f"Tentatives d'echec detectees : {len(failed_logins)}\n")

    # 3. Détection de brute force sur seuil
    alerts = detect_brute_force(failed_logins, threshold=5)

    # 4. Affichage des alertes SOC
    display_alerts(alerts)

    # 5. Persistance dans la base SQLite
    init_db(db_path)
    saved_count = save_alerts(alerts, db_path)
    print(f"\nIncidents sauvegardes dans la base SQLite : {saved_count}")

    # 6. Historique récent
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


if __name__ == "__main__":
    main()
