"""Lecteur de fichiers de logs pour l'assistant SOC.

Ce module permet de lire un fichier de logs texte et d'en extraire
la liste des lignes non vides, prête pour une analyse ultérieure (regex, etc.).
Supporte les adresses IPv4 et IPv6 dans les lignes sshd.
"""

import os
import re
from datetime import datetime
from pathlib import Path


def read_log_file(file_path: str) -> list[str]:
    """Lit un fichier de logs et retourne la liste des lignes non vides.

    Gère proprement :
        - fichier inexistant (message clair, retourne liste vide)
        - absence de permission de lecture (message clair, retourne liste vide)
        - lignes corrompues ou mal formees (ignorees)

    Args:
        file_path: Chemin vers le fichier de logs à lire.

    Returns:
        Liste des lignes non vides du fichier (sauts de ligne retirés).
    """
    path = Path(file_path)

    if not path.exists():
        print(f"[ERREUR] Le fichier de logs '{file_path}' n'existe pas.")
        return []

    if not path.is_file():
        print(f"[ERREUR] Le chemin '{file_path}' n'est pas un fichier valide.")
        return []

    try:
        with path.open("r", encoding="utf-8", errors="replace") as file:
            lines = [line.rstrip("\n") for line in file if line.strip()]
    except PermissionError:
        print(
            f"[ERREUR] Permission de lecture refusee pour '{file_path}'. "
            "Verifiez les droits d'acces au fichier."
        )
        return []
    except OSError as exc:
        print(f"[ERREUR] Impossible de lire '{file_path}' : {exc}")
        return []

    return lines


def _parse_timestamp(ts_str: str) -> datetime | None:
    """Parse un horodatage syslog du type 'Jan 10 04:20:11' en datetime.

    L'annee n'etant pas presente dans les logs syslog, l'annee courante
    est supposee.

    Args:
        ts_str: Chaine horodatage au format syslog.

    Returns:
        Objet datetime correspondant, ou None si l'analyse echoue.
    """
    try:
        dt = datetime.strptime(ts_str, "%b %d %H:%M:%S")
        now = datetime.now()
        return dt.replace(year=now.year)
    except (ValueError, OverflowError):
        return None


# Regex supporte IPv4 (192.168.1.1) et IPv6 (2001:db8::1 ou [2001:db8::1]).
FAILED_LOGIN_RE = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r".*Failed password for"
    r"(?:\s+invalid user)?\s+(?P<username>\S+)"
    r"\s+from\s+(?:\[)?(?P<ip>[0-9a-fA-F:.]+)(?:\])?\s+port",
    re.IGNORECASE,
)


def extract_failed_logins(lines: list[str]) -> list[dict]:
    """Extrait les tentatives de connexion SSH échouées d'une liste de lignes.

    Ne conserve que les lignes contenant "failed password" et retourne, pour
    chacune, un dictionnaire avec les cles :
        - timestamp : date et heure du log (chaine brute)
        - timestamp_dt : objet datetime pour calculs de fenetre glissante
        - username  : nom d'utilisateur cible (sans le prefixe "invalid user")
        - ip        : adresse IP source (IPv4 ou IPv6)

    Les lignes mal formees ou ne correspondant pas au motif sont ignorees
    sans lever d'exception.

    Args:
        lines: Liste de lignes de logs brutes.

    Returns:
        Liste de dictionnaires representant chaque echec de connexion detecte.
    """
    failed_logins: list[dict] = []
    for line in lines:
        if "failed password" not in line.lower():
            continue

        match = FAILED_LOGIN_RE.search(line)
        if not match:
            # Ligne contenant "failed password" mais mal formee : ignoree
            continue

        ts_str = match.group("timestamp")
        ts_dt = _parse_timestamp(ts_str)

        failed_logins.append(
            {
                "timestamp": ts_str,
                "timestamp_dt": ts_dt,
                "username": match.group("username"),
                "ip": match.group("ip"),
            }
        )

    return failed_logins
