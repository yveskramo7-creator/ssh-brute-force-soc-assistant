"""Point d'entrée principal de l'assistant SOC.

Enchaîne la lecture du log, l'extraction des échecs de connexion, la
détection de brute force sur seuil et l'affichage des alertes SOC.
"""

from detector import detect_brute_force, display_alerts
from parser import extract_failed_logins, read_log_file


def main() -> None:
    file_path = "data/sample_auth.log"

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


if __name__ == "__main__":
    main()
