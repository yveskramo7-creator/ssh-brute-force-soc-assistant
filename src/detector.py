"""Module de détection de tentatives de brute force SSH.

Ce module regroupe les échecs de connexion par adresse IP source et génère
des alertes SOC lorsque le nombre d'echecs pour une IP depasse un seuil,
optionnellement dans une fenetre de temps glissante.
"""

from collections import defaultdict
from datetime import datetime, timedelta


def detect_brute_force(
    failed_logins: list[dict],
    threshold: int = 5,
    window_seconds: int | None = None,
    allowlist: set[str] | None = None,
) -> list[dict]:
    """Détecte les attaques de brute force par regroupement sur l'adresse IP.

    Pour chaque IP dont le nombre d'echecs depasse strictement le seuil
    (optionnelment dans une fenetre glissante), génère un dictionnaire
    d'alerte contenant :
        - ip
        - attempt_count
        - targeted_users (liste triee des utilisateurs uniques)
        - first_seen (premier horodatage)
        - severity ("CRITICAL" si >= 10 tentatives, sinon "HIGH")

    Args:
        failed_logins: Liste des échecs extraits par extract_failed_logins.
        threshold: Seuil de nombre d'echecs au-delà duquel une alerte est
            levée (par defaut 5).
        window_seconds: Fenetre de temps glissante en secondes. Si None,
            toutes les tentatives sont comptabilisees. Si fourni, seules
            les tentatives survenues dans les dernieres window_seconds
            secondes sont comptees.
        allowlist: Ensemble d'adresses IP a ignorer (exclusion avant comptage).

    Returns:
        Liste de dictionnaires d'alertes, un par IP détectée.
    """
    allowlist = allowlist or set()
    now = datetime.now()

    # Fenetre de temps : calculer la borne inférieure si window_seconds est defini
    window_start = None
    if window_seconds is not None:
        window_start = now - timedelta(seconds=window_seconds)

    by_ip: dict[str, list[dict]] = defaultdict(list)

    for entry in failed_logins:
        ip = entry["ip"]

        # Ignorer les IP en allowlist
        if ip in allowlist:
            continue

        # Appliquer la fenetre glissante si demandee
        if window_start is not None:
            ts_dt = entry.get("timestamp_dt")
            if ts_dt is None:
                continue  # Ignorer les entrees sans horodatage parseable
            if ts_dt < window_start:
                continue  # Hors fenetre glissante

        by_ip[ip].append(entry)

    alerts: list[dict] = []
    for ip, entries in by_ip.items():
        attempt_count = len(entries)
        if attempt_count <= threshold:
            continue

        targeted_users = sorted({e["username"] for e in entries})
        # Trier par timestamp_dt si disponible, sinon prendre le premier
        sortable = [
            e for e in entries if e.get("timestamp_dt") is not None
        ]
        if sortable:
            sortable.sort(key=lambda e: e["timestamp_dt"])
            first_seen = sortable[0]["timestamp"]
        else:
            first_seen = entries[0]["timestamp"]

        severity = "CRITICAL" if attempt_count >= 10 else "HIGH"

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

    Si aucune alerte n'est presente, affiche un message indiquant qu'aucun
    seuil n'a ete franchi.

    Args:
        alerts: Liste de dictionnaires d'alertes retourne par
            detect_brute_force.
    """
    if not alerts:
        print("Aucun seuil de brute force n'a ete franchi. Aucune alerte SOC.")
        return

    print(f"Alerte(s) SOC détectée(s) : {len(alerts)}")
    print("=" * 60)

    for index, alert in enumerate(alerts, start=1):
        users = ", ".join(alert["targeted_users"])
        print(f"\n[ALERTE #{index}]")
        print(f"  Adresse IP      : {alert['ip']}")
        print(f"  Nombre d'echecs : {alert['attempt_count']}")
        print(f"  Utilisateurs cibles : {users}")
        print(f"  Premiere detection  : {alert['first_seen']}")
        print(f"  Severite        : {alert['severity']}")
        print("-" * 60)
