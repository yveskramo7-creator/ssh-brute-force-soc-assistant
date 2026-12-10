"""Module de gestion de la base de données SQLite pour les alertes SOC.

Utilise sqlite3, datetime et pathlib. Le chemin par défaut de la base est
data/soc_alerts.db.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB_PATH = "data/soc_alerts.db"


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    """Initialise la base de données SQLite.

    Crée le dossier parent si nécessaire puis la table incidents si elle
    n'existe pas.

    Colonnes de la table incidents :
        id, recorded_at, source_ip, attempt_count, targeted_users,
        first_seen, last_seen, severity
    """
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recorded_at TEXT,
                source_ip TEXT,
                attempt_count INTEGER,
                targeted_users TEXT,
                first_seen TEXT,
                last_seen TEXT,
                severity TEXT
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def save_alerts(alerts: list[dict], db_path: str = DEFAULT_DB_PATH) -> int:
    """Insère chaque alerte détectée dans la table incidents.

    Les requêtes SQL sont paramétrées avec des jokers ?. Retourne le nombre
    d'incidents effectivement enregistrés.
    """
    if not alerts:
        return 0

    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    recorded_at = datetime.now(timezone.utc).isoformat()

    conn = sqlite3.connect(str(path))
    try:
        cursor = conn.cursor()
        inserted = 0
        for alert in alerts:
            targeted_users_str = ", ".join(alert["targeted_users"])
            cursor.execute(
                """
                INSERT INTO incidents
                    (recorded_at, source_ip, attempt_count, targeted_users,
                     first_seen, last_seen, severity)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    recorded_at,
                    alert["ip"],
                    alert["attempt_count"],
                    targeted_users_str,
                    alert["first_seen"],
                    alert["first_seen"],  # last_seen : identique à first_seen car non dispo dans l'alerte
                    alert["severity"],
                ),
            )
            inserted += 1
        conn.commit()
        return inserted
    finally:
        conn.close()


def get_recent_alerts(
    limit: int = 5, db_path: str = DEFAULT_DB_PATH
) -> list[dict]:
    """Relit les derniers incidents enregistrés, du plus récent au plus ancien."""
    path = Path(db_path)
    if not path.exists():
        return []

    conn = sqlite3.connect(str(path))
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(
            """
            SELECT id, recorded_at, source_ip, attempt_count, targeted_users,
                   first_seen, last_seen, severity
            FROM incidents
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
