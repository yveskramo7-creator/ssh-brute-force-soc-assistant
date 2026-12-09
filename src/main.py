"""Point d'entrée principal de l'assistant SOC.

Charge le fichier de logs d'exemple, extrait les tentatives de connexion
SSH échouées et affiche le detail de chacune ainsi que le total detecte.
"""

from parser import extract_failed_logins, read_log_file


def main() -> None:
    file_path = "data/sample_auth.log"
    lines = read_log_file(file_path)

    print(f"Nombre de lignes chargees : {len(lines)}\n")

    failed_logins = extract_failed_logins(lines)

    print(f"Tentatives echec detectees : {len(failed_logins)}")
    print("Detail des tentatives :")
    for index, attempt in enumerate(failed_logins, start=1):
        print(
            f"{index}: timestamp={attempt['timestamp']} | "
            f"username={attempt['username']} | ip={attempt['ip']}"
        )


if __name__ == "__main__":
    main()
