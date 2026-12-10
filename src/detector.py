"""Module de détection de tentatives de brute force SSH.

Ce module regroupe les échecs de connexion par adresse IP source et génère
des alertes SOC lorsque le nombre d'echecs pour une IP depasse un seuil.
"""

from collections import defaultdict


def detect_brute_force(
    failed_logins: list[dict[str, str]], threshold: int = 5
) -> list[dict]:
    """Détecte les attaques de brute force par regroupement sur l'adresse IP.

    Pour chaque IP dont le nombre d'echecs depasse strictement le seuil,
    génère un dictionnaire d'alerte contenant :
        - ip
        - attempt_count
        - targeted_users (liste triee des utilisateurs uniques)
        - first_seen (premier horodatage)
        - severity ("CRITICAL" si >= 10 tentatives, sinon "HIGHT")

    Args:
        failed_logins: Liste des échecs extraits par extract_failed_logins.
        threshold: Seuil de nombre d'echecs au-delà duquel une alerte est
            levée (par defaut 5).

    Returns:
        Liste de dictionnaires d'alertes, un par IP détectée.
    """
    by_ip: dict[str, list[dict[str, str]]] = defaultdict(list)

    for entry in failed_logins:
        by_ip[entry["ip"]].append(entry)

    alerts: list[dict] = []
    for ip, entries in by_ip.items():
        attempt_count = len(entries)
        if attempt_count <= threshold:
            continue

        targeted_users = sorted({e["username"] for e in entries})
        first_seen = entries[0]["timestamp"]
        severity = "CRITICAL" if attempt_count >= 10 else "HIGHT"

        alerts.append(
            {
                "ip": ip,
                "attempt_count": attempt_count,
                "targeted_users": targeted_users,
                "first_seen": first_seen,
                "severity": severity,
            }
        )

    return alerts


def display_alerts(alerts: list[dict]) -> None:
    """Affiche un bloc d'alerte SOC lisible pour chaque attaque détectée.

    Si aucune alerte n'est présente, affiche un message indiquant qu'aucun
    seuil n'a été franchi.

    Args:
        alerts: Liste de dictionnaires d'alertes retournée par
            detect_brute_force.
    """
    if not alerts:
        print("Aucun seuil de brute force n'a été franchi. Aucune alerte SOC.")
        return

    print(f"Alerte(s) SOC détectée(s) : {len(alerts)}")
    print("=" * 60)

    for index, alert in enumerate(alerts, start=1):
        users = ", ".join(alert["targeted_users"])
        print(f"\n[ALERTE #{index}]")
        print(f"  Adresse IP      : {alert['ip']}")
        print(f"  Nombre d'échecs : {alert['attempt_count']}")
        print(f"  Utilisateurs cibles : {users}")
        print(f"  Première détection  : {alert['first_seen']}")
        print(f"  Sévérité        : {alert['severity']}")
        print("-" * 60)
