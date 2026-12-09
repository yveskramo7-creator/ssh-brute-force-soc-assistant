"""Lecteur de fichiers de logs pour l'assistant SOC.

Ce module permet de lire un fichier de logs texte et d'en extraire
la liste des lignes non vides, prête pour une analyse ultérieure (regex, etc.).
"""

import re
from pathlib import Path


def read_log_file(file_path: str) -> list[str]:
    """Lit un fichier de logs et retourne la liste des lignes non vides.

    Args:
        file_path: Chemin vers le fichier de logs à lire.

    Returns:
        Liste des lignes non vides du fichier (sauts de ligne retirés).

    Raises:
        FileNotFoundError: Si le fichier indique n'existe pas ou n'est pas un
            fichier lisible.
    """
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Le fichier de logs '{file_path}' n'existe pas.")

    if not path.is_file():
        raise FileNotFoundError(f"Le chemin '{file_path}' n'est pas un fichier valide.")

    with path.open("r", encoding="utf-8", errors="replace") as file:
        lines = [line.rstrip("\n") for line in file if line.strip()]

    return lines


def extract_failed_logins(lines: list[str]) -> list[dict[str, str]]:
    """Extrait les tentatives de connexion SSH échouées d'une liste de lignes.

    Ne conserve que les lignes contenant "failed password" et retourne, pour
    chacune, un dictionnaire avec les cles :
        - timestamp : date et heure du log
        - username  : nom d'utilisateur cible (sans le prefixe "invalid user")
        - ip        : adresse IPv4 source

    Args:
        lines: Liste de lignes de logs brutes.

    Returns:
        Liste de dictionnaires representant chaque echec de connexion detecte.
    """
    failed_regex = re.compile(
        r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        r".*Failed password for"
        r"(?:\s+invalid user)?\s+(?P<username>\S+)"
        r"\s+from\s+(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})",
        re.IGNORECASE,
    )

    failed_logins: list[dict[str, str]] = []
    for line in lines:
        if "failed password" not in line.lower():
            continue

        match = failed_regex.search(line)
        if match:
            failed_logins.append(
                {
                    "timestamp": match.group("timestamp"),
                    "username": match.group("username"),
                    "ip": match.group("ip"),
                }
            )

    return failed_logins
