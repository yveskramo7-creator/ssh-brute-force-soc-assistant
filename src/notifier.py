"""Module de notification webhook pour l'assistant SOC temps réel.

Envoie des alertes via un webhook HTTP (JSON, champ "content") en utilisant
uniquement la bibliotheque standard Python (urllib.request).

Inclut une logique de reprise (retry) avec backoff exponentiel, la gestion
du code HTTP 429 (rate limit) avec lecture de l'en-tete Retry-After, et un
timeout reseau. L'URL du webhook n'est jamais affichee dans les messages
d'erreur ou les logs.
"""

import json
import logging
import os
import time as time_module
import urllib.error
import urllib.request

USER_AGENT = "curl/8.0"
MAX_RETRIES = 3
BASE_DELAY = 1  # secondes

_LOGGER = logging.getLogger("ssh-soc-assistant.notifier")


def send_webhook_alert(alert: dict, report: str) -> bool:
    """Envoie une alerte SOC vers un webhook HTTP.

    Le corps de la requete est un JSON avec un champ "content" contenant un
    message formate resumant l'alerte et le rapport associe.

    L'URL du webhook est lue depuis la variable d'environnement
    ``SOC_WEBHOOK_URL``. Si elle n'est pas definie, un message d'information
    est affiche et la fonction retourne False sans lever d'exception.

    En cas d'erreur reseau (URLError, TimeoutError) ou de code HTTP 429
    (rate limite), jusqu'a MAX_RETRIES tentatives sont effectuees avec un
    backoff exponentiel (ou lecture de Retry-After pour le 429).

    L'URL complète et le token du webhook ne sont jamais affiches dans les
    messages d'erreur.

    Args:
        alert: Dictionnaire d'alerte (ip, attempt_count, targeted_users,
            first_seen, severity).
        report: Rapport SOC (texte) associe a l'alerte.

    Returns:
        True si l'envoi a reussi, False sinon (inclut URL non definie).
    """
    webhook_url = os.getenv("SOC_WEBHOOK_URL")
    if not webhook_url:
        _LOGGER.info(
            "SOC_WEBHOOK_URL non definie. Notification webhook ignoree."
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

    last_error = ""
    for attempt in range(MAX_RETRIES):
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                body = response.read().decode("utf-8")
            _LOGGER.info(
                "Alerte envoyee avec succes (HTTP %s)", response.status
            )
            return True
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code}"
            if exc.code == 429 and attempt < MAX_RETRIES - 1:
                # Rate limite : lire Retry-After ou backoff exponentiel
                retry_after = exc.headers.get("Retry-After")
                if retry_after:
                    try:
                        delay = int(retry_after)
                    except ValueError:
                        delay = BASE_DELAY * (2 ** attempt)
                else:
                    delay = BASE_DELAY * (2 ** attempt)
                _LOGGER.warning(
                    "Rate limite (429), nouvel essai dans %ds...", delay
                )
                time_module.sleep(delay)
                continue
            # Autres erreurs HTTP : pas de retry
            _LOGGER.error("Erreur HTTP %s", exc.code)
            return False
        except (urllib.error.URLError, TimeoutError) as exc:
            last_error = type(exc).__name__
            if attempt < MAX_RETRIES - 1:
                delay = BASE_DELAY * (2 ** attempt)
                _LOGGER.warning(
                    "Erreur reseau, nouvel essai dans %ds...", delay
                )
                time_module.sleep(delay)
                continue
            _LOGGER.error(
                "Echec de l'envoi apres %d tentatives "
                "(derniere erreur : %s)", MAX_RETRIES, last_error
            )
            return False

    _LOGGER.error(
        "Echec de l'envoi apres %d tentatives "
        "(derniere erreur : %s)", MAX_RETRIES, last_error
    )
    return False
