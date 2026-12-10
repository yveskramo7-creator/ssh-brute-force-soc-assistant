"""Couche assistant IA SOC.

Fournit l'anonymisation des IP, la sanitisation des alertes et la génération
d'un rapport SOC via l'API NVIDIA NIM. Si la clé API est absente ou si tous
les modèles testés retournent une erreur HTTP, un rapport SOC structuré est
généré hors-ligne à partir des alertes anonymisées.
"""

import json
import os
import re
import sqlite3
import urllib.error
import urllib.request
from typing import Any

MODELS_ENDPOINT = "https://integrate.api.nvidia.com/v1/models"
CHAT_ENDPOINT = "https://integrate.api.nvidia.com/v1/chat/completions"

# Modeles chat standards tries par ordre de preference.
CHAT_MODELS: list[str] = [
    "nvidia/nemotron-3.5-super-vl-120b-a12b",
    "nvidia/llama-3.3-nemotron-super-49b-v1.5",
    "meta/llama-3.1-8b-instruct",
    "mistralai/mistral-7b-instruct-v0.3",
]

USER_AGENT = "curl/8.0"

OPENCODE_DB_PATH = os.path.expanduser("~/.local/share/opencode/opencode.db")

# Regex stricte pour extraire un identifiant de modèle au format
# provider/model-id (ex: nvidia/llama-3.3-nemotron-super-49b-v1.5).
_MODEL_ID_RE = re.compile(
    r"\b([a-z0-9-]+/[a-z0-9._-]+(?:-v\d+(?:\.\d+)*)?)\b"
)

_MODEL_TOKENS = ("nvidia", "nemotron", "llama", "mistral")


def anonymize_ip(ip: str) -> str:
    """Masque les deux derniers octets d'une adresse IPv4.

    Exemple : 185.220.101.34 devient 185.220.XXX.XXX.

    Args:
        ip: Adresse IPv4 au format texte.

    Returns:
        Adresse IPv4 avec les deux derniers octets remplaces par XXX.
    """
    octets = ip.split(".")
    if len(octets) == 4:
        return f"{octets[0]}.{octets[1]}.XXX.XXX"
    return ip


def sanitize_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Retourne une copie des alertes avec les adresses IP anonymisees.

    Args:
        alerts: Liste de dictionnaires d'alertes contenant au moins la cle
            ``ip``.

    Returns:
        Nouvelle liste de dictionnaires dont les valeurs de la cle ``ip`` ont
        ete anonymisees.
    """
    sanitized: list[dict[str, Any]] = []
    for alert in alerts:
        entry = dict(alert)
        entry["ip"] = anonymize_ip(entry.get("ip", ""))
        sanitized.append(entry)
    return sanitized


def find_model_in_opencode_db() -> str | None:
    """Cherche un identifiant de modele dans ~/.local/share/opencode/.

    Parcourt les tables ``kv`` et ``credential`` de la base SQLite Opencode a
    la recherche d'un identifiant de modele au format ``provider/model-id``
    contenant un des tokens : nvidia, nemotron, llama, mistral.

    Returns:
        L'identifiant de modele trouve, ou None.
    """
    db_path = OPENCODE_DB_PATH
    if not os.path.exists(db_path):
        return None

    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        for table in ("kv", "credential"):
            try:
                rows = conn.execute(
                    f"SELECT value FROM {table} WHERE value IS NOT NULL"
                ).fetchall()
                for row in rows:
                    value = row["value"]
                    if isinstance(value, str):
                        lowered = value.lower()
                        if not any(
                            token in lowered for token in _MODEL_TOKENS
                        ):
                            continue
                        for match in _MODEL_ID_RE.finditer(value):
                            candidate = match.group(1)
                            cand_lower = candidate.lower()
                            if any(
                                token in cand_lower for token in _MODEL_TOKENS
                            ):
                                return candidate
            except sqlite3.DatabaseError:
                continue
        conn.close()
    except sqlite3.Error:
        return None
    return None


def _build_headers(api_key: str) -> dict[str, str]:
    """Retourne les headers communs pour les requetes vers l'API NVIDIA."""
    return {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
    }


def _call_chat(
    api_key: str, model_id: str, payload: dict[str, Any]
) -> tuple[bool, str]:
    """Tente un appel chat/completions pour un modele donne.

    Args:
        api_key: Cle API NVIDIA.
        model_id: Identifiant du modele a utiliser.
        payload: Corps de la requete JSON (sans la cle "model").

    Returns:
        Un tuple (succès, message). Si succès est True, message contient le
        texte du rapport. Sinon, message contient l'erreur rencontre.
    """
    request_payload = dict(payload)
    request_payload["model"] = model_id

    data = json.dumps(request_payload).encode("utf-8")
    request = urllib.request.Request(
        CHAT_ENDPOINT,
        data=data,
        headers=_build_headers(api_key),
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}"
    except urllib.error.URLError as exc:
        return False, f"Erreur de connexion : {exc.reason}"

    try:
        result = json.loads(body)
        return True, result["choices"][0]["message"]["content"]
    except (KeyError, IndexError, json.JSONDecodeError) as exc:
        return False, f"Erreur de lecture de la reponse : {exc}\nReponse brute : {body}"


def generate_offline_report(
    alerts: list[dict[str, Any]],
) -> str:
    """Génère un rapport SOC structuré hors-ligne à partir des alertes.

    Ce rapport est utilisé lorsque la clé API NVIDIA est absente ou que tous
    les modèles testés retournent une erreur HTTP.

    Args:
        alerts: Liste de dictionnaires d'alertes anonymisées contenant au
            moins les clés ip, attempt_count, targeted_users, first_seen,
            severity.

    Returns:
        Rapport SOC structuré sous forme de texte (en français).
    """
    if not alerts:
        return (
            "RAPPORT SOC HORS-LIGNE\n"
            "========================\n\n"
            "Aucune alerte brute force n'a été détectée. Aucun incident à rapporter.\n"
        )

    total_alerts = len(alerts)
    total_attempts = sum(a.get("attempt_count", 0) for a in alerts)
    all_ips = sorted({a.get("ip", "inconnue") for a in alerts})
    all_users = sorted(
        {u for a in alerts for u in a.get("targeted_users", [])}
    )
    worst_severity = "CRITICAL" if any(
        a.get("severity") == "CRITICAL" for a in alerts
    ) else "HIGH"

    lines: list[str] = []
    lines.append("RAPPORT SOC HORS-LIGNE")
    lines.append("========================")
    lines.append("")
    lines.append("1. Résumé de l'attaque")
    lines.append("   - Nombre d'alertes détectées : {}".format(total_alerts))
    lines.append(
        "   - Nombre total de tentatives échouées : {}".format(total_attempts)
    )
    lines.append("   - Adresses IP source (anonymisées) : {}".format(", ".join(all_ips)))
    lines.append(
        "   - Utilisateurs ciblés : {}".format(", ".join(all_users) if all_users else "aucun")
    )
    lines.append("   - Sévérité maximale : {}".format(worst_severity))
    lines.append("")
    lines.append("   Détails par alerte :")
    for idx, alert in enumerate(alerts, start=1):
        users = ", ".join(alert.get("targeted_users", []))
        lines.append(
            "   #{}: IP={}, échecs={}, utilisateurs={}, première détection={}, sévérité={}".format(
                idx,
                alert.get("ip", "inconnue"),
                alert.get("attempt_count", 0),
                users if users else "aucun",
                alert.get("first_seen", "inconnu"),
                alert.get("severity", "inconnue"),
            )
        )
    lines.append("")

    lines.append("2. Technique MITRE ATT&CK")
    lines.append("   - T1110 - Brute Force")
    lines.append(
        "   - Description : tentatives répétées d'authentification SSH "
        "échouées visant à deviner des mots de passe ou à énumérer des comptes."
    )
    lines.append("")

    lines.append("3. Actions de remédiation Linux recommandées")
    lines.append("   a) Fail2ban :")
    lines.append("      - Créer/éditer /etc/fail2ban/jail.local :")
    lines.append("          [sshd]")
    lines.append("          enabled = true")
    lines.append("          port = ssh")
    lines.append("          filter = sshd")
    lines.append("          logpath = /var/log/auth.log")
    lines.append("          maxretry = 3")
    lines.append("          bantime = 1h")
    lines.append("      - Redémarrer : sudo systemctl restart fail2ban")
    lines.append("")
    lines.append("   b) sshd_config :")
    lines.append("      - Éditer /etc/ssh/sshd_config :")
    lines.append("          PermitRootLogin no")
    lines.append("          PasswordAuthentication no")
    lines.append("          MaxAuthTries 3")
    lines.append("      - Redémarrer : sudo systemctl restart ssh")
    lines.append("")
    lines.append("   c) UFW :")
    lines.append("      - Bloquer l'IP source : sudo ufw deny from <IP> to any")
    lines.append("      - Vérifier : sudo ufw status numbered")
    lines.append("")

    lines.append("Conclusion : une campagne de brute force SSH a été détectée. "
                 "Les actions ci-dessus doivent être appliquées immédiatement.")
    return "\n".join(lines)


def generate_soc_report(alerts: list[dict[str, Any]]) -> str:
    """Génère un rapport SOC via l'API NVIDIA NIM ou hors-ligne.

    Lit la clé API depuis la variable d'environnement ``NVIDIA_API_KEY`` (jamais
    codée en dur). Si la clé est absente, ou si tous les modèles testés
    retournent une erreur HTTP, génère automatiquement un rapport SOC structuré
    hors-ligne à partir des alertes anonymisées.

    Les modèles sont testés dans l'ordre :
        1. nvidia/nemotron-3.5-super-vl-120b-a12b
        2. nvidia/llama-3.3-nemotron-super-49b-v1.5
        3. meta/llama-3.1-8b-instruct
        4. mistralai/mistral-7b-instruct-v0.3
        5. Modèle trouvé dans ~/.local/share/opencode/ (optionnel)

    Args:
        alerts: Liste de dictionnaires d'alertes détectées.

    Returns:
        Rapport SOC sous forme de texte (en français).
    """
    api_key = os.getenv("NVIDIA_API_KEY")
    sanitized = sanitize_alerts(alerts)

    if not api_key:
        return generate_offline_report(sanitized)

    system_prompt = (
        "Tu es un analyste SOC senior specialise en reponse aux incidents. "
        "Analyse les alertes de brute force SSH ci-dessous (donnees anonymisees). "
        "Fournis un rapport structure en francais contenant :\n"
        "1. Resume de l'attaque (cible, volume, periode).\n"
        "2. Evaluation de la gravite.\n"
        "3. Techniques MITRE ATT&CK pertinentes (exemple T1110 - Brute Force).\n"
        "4. Trois actions de remediation sous Linux : configuration de Fail2ban, "
        "durcissement de sshd_config et regles UFW.\n"
        "Sois concis et operationnel."
    )

    payload: dict[str, Any] = {
        "messages": [
            {"role": "system", "content": system_prompt},
            {
                "role": "user",
                "content": (
                    "Alertes SOC a analyser (JSON, donnees anonymisees) :\n"
                    + json.dumps(sanitized, indent=2, ensure_ascii=False)
                ),
            },
        ],
        "temperature": 0.3,
        "max_tokens": 800,
    }

    # Constitue la liste ordonnée des modèles à tester.
    models_to_try = list(CHAT_MODELS)
    opencode_model = find_model_in_opencode_db()
    if opencode_model and opencode_model not in models_to_try:
        models_to_try.append(opencode_model)

    last_error = ""
    for model_id in models_to_try:
        success, message = _call_chat(api_key, model_id, payload)
        if success:
            return message
        last_error += f"\n[modele {model_id}] {message}"

    # Tous les modèles ont échoué : bascule sur le rapport hors-ligne.
    return (
        "Tous les modèles NVIDIA ont retourné une erreur. "
        "Génération d'un rapport SOC hors-ligne à la place."
        + last_error
        + "\n\n"
        + generate_offline_report(sanitized)
    )
