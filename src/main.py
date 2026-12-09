"""Point d'entrée principal de l'assistant SOC.

Charge le fichier de logs d'exemple et affiche en terminal le nombre
de lignes ainsi que leur contenu brut.
"""

from parser import read_log_file


def main() -> None:
    file_path = "data/sample_auth.log"
    lines = read_log_file(file_path)

    print(f"Nombre de lignes chargees : {len(lines)}")
    print("Contenu des lignes :")
    for index, line in enumerate(lines, start=1):
        print(f"{index}: {line}")


if __name__ == "__main__":
    main()
