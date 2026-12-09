"""Lecteur de fichiers de logs pour l'assistant SOC.

Ce module permet de lire un fichier de logs texte et d'en extraire
la liste des lignes non vides, prête pour une analyse ultérieure (regex, etc.).
"""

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
