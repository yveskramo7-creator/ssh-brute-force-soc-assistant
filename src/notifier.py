"""Module de notification webhook pour l'assistant SOC temps réel.

Envoie des alertes via un webhook HTTP (JSON, champ "content") en utilisant
uniquement la bibliothèque standard Python (urllib.request).
"""

import json
import os
import urllib.error
import urllib.request

USER_AGENT = "curl/8.0"


def send_webhook_alert(alert: dict, report: str) -> bool:
    """Envoie une alerte SOC vers un webhook HTTP.

    Le corps de la requête est un JSON avec un champ "content" contenant un
    message formaté résumant l'alerte et le rapport associé.

    L'URL du webhook est lue depuis la variable d'environnement
    ``SOC_WEBHOOK_URL``. Si elle n'est pas définie, un message d'information
    est affiché et la fonction retourne False sans lever d'exception.

    Args:
        alert: Dictionnaire d'alerte (ip, attempt_count, targeted_users,
            first_seen, severity).
        report: Rapport SOC (texte) associé à l'alerte.

    Returns:
        True si l'envoi a réussi, False sinon (inclut URL non définie).
    """
    webhook_url = os.getenv("SOC_WEBHOOK_URL")
    if not webhook_url:
        print(
            "[INFO] SOC_WEBHOOK_URL non definie. "
            "Notification webhook ignoree."
        )
        return False

    users = ", ".join(alert.get("targeted_users", []))
    content = (
        f"Alerte SOC brute-force SSH\n"
        f"  IP source (anonymisee) : {alert.get('ip', 'inconnue')}\n"
        f"  Nombre d'echecs        : {alert.get('attempt_count', 0)}\n"
        f"  Utilisateurs cibles    : {users if users else 'aucun'}\n"
        f"  Premiere detection     : {alert.get('first_seen', 'inconnu')}\n"
        f"  Severite               : {alert.get('severity', 'inconnue')}\n"
        f"\nRapport :\n{report[:500]}"
    )

    payload = {"content": content[:1900]}
    data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        webhook_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8")
        print(f"[WEBHOOK] Alerte envoyee avec succes (HTTP {response.status})")
        return True
    except urllib.error.HTTPError as exc:
        print(
            f"[WEBHOOK] Erreur HTTP {exc.code} : "
            f"{exc.read().decode('utf-8', errors='replace')}"
        )
        return False
    except urllib.error.URLError as exc:
        print(f"[WEBHOOK] Erreur de connexion : {exc.reason}")
        return False
