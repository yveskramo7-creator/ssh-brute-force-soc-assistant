"""Tests unitaires pour src/database.py (base SQLite temporaire)."""

import os
import sys
import unittest
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from database import init_db, save_alerts, get_recent_alerts, DEFAULT_DB_PATH


class TestDatabase(unittest.TestCase):
    """Tests de la base de données SQLite."""

    def setUp(self):
        """Cree une base temporaire pour chaque test."""
        self.tmp_fd, self.tmp_path = tempfile.mkstemp(suffix=".db")
        os.close(self.tmp_fd)

    def tearDown(self):
        """Supprime la base temporaire."""
        if os.path.exists(self.tmp_path):
            os.unlink(self.tmp_path)

    def test_init_db_cree_table(self):
        """init_db cree la table incidents si elle n'existe pas."""
        init_db(self.tmp_path)
        # Verifier que la base existe et la table est creee
        import sqlite3
        conn = sqlite3.connect(self.tmp_path)
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='incidents'"
        )
        row = cursor.fetchone()
        self.assertIsNotNone(row)
        conn.close()

    def test_save_alerts_insere(self):
        """save_alerts insere les alertes et retourne le nombre enregistre."""
        init_db(self.tmp_path)
        alerts = [
            {
                "ip": "185.220.101.34",
                "attempt_count": 6,
                "targeted_users": ["root", "admin"],
                "first_seen": "Jan 10 04:20:11",
                "severity": "HIGH",
            },
            {
                "ip": "10.0.0.99",
                "attempt_count": 1,
                "targeted_users": ["test"],
                "first_seen": "Jan 10 04:15:22",
                "severity": "HIGH",
            },
        ]
        count = save_alerts(alerts, self.tmp_path)
        self.assertEqual(count, 2)

    def test_save_alerts_vide_retourne_zero(self):
        """Une liste vide retourne 0."""
        init_db(self.tmp_path)
        count = save_alerts([], self.tmp_path)
        self.assertEqual(count, 0)

    def test_get_recent_alerts_relit(self):
        """get_recent_alerts relit les derniers incidents."""
        init_db(self.tmp_path)
        alerts = [
            {
                "ip": "185.220.101.34",
                "attempt_count": 6,
                "targeted_users": ["root"],
                "first_seen": "Jan 10 04:20:11",
                "severity": "HIGH",
            },
        ]
        save_alerts(alerts, self.tmp_path)
        recent = get_recent_alerts(limit=5, db_path=self.tmp_path)
        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["source_ip"], "185.220.101.34")
        self.assertEqual(recent[0]["attempt_count"], 6)
        self.assertEqual(recent[0]["targeted_users"], "root")
        self.assertEqual(recent[0]["severity"], "HIGH")

    def test_get_recent_alerts_base_inexistante_retourne_vide(self):
        """Une base inexistante retourne une liste vide sans planter."""
        recent = get_recent_alerts(limit=5, db_path="/tmp/nonexistent_xyz.db")
        self.assertEqual(recent, [])

    def test_default_db_path_constante(self):
        """DEFAULT_DB_PATH pointe vers data/soc_alerts.db."""
        self.assertEqual(DEFAULT_DB_PATH, "data/soc_alerts.db")


if __name__ == "__main__":
    unittest.main()
