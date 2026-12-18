"""Tests unitaires pour src/detector.py."""

import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from detector import detect_brute_force


def _make_entry(ip, username, offset_seconds=0):
    """Cree une entree d'echec avec un timestamp relatif a maintenant."""
    now = datetime.now()
    ts_dt = now - timedelta(seconds=offset_seconds)
    return {
        "timestamp": ts_dt.strftime("%b %d %H:%M:%S"),
        "timestamp_dt": ts_dt,
        "username": username,
        "ip": ip,
    }


class TestDetectBruteForceThreshold(unittest.TestCase):
    """Tests du seuil de detection."""

    def test_sous_seuil_pas_d_alerte(self):
        """Moins ou egal au seuil ne declenche pas d'alerte."""
        entries = [_make_entry("185.220.101.34", "root", 10) for _ in range(5)]
        alerts = detect_brute_force(entries, threshold=5)
        self.assertEqual(len(alerts), 0)

    def test_au_seuil_pas_d_alerte(self):
        """Exactement au seuil ne declenche pas d'alerte (depasse strictement)."""
        entries = [_make_entry("185.220.101.34", "root", 10) for _ in range(5)]
        alerts = detect_brute_force(entries, threshold=5)
        self.assertEqual(len(alerts), 0)

    def test_au_dessus_seuil_alerte(self):
        """Au-dessus du seuil declenche une alerte."""
        entries = [_make_entry("185.220.101.34", "root", 10) for _ in range(6)]
        alerts = detect_brute_force(entries, threshold=5)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "185.220.101.34")
        self.assertEqual(alerts[0]["attempt_count"], 6)
        self.assertEqual(alerts[0]["targeted_users"], ["root"])
        self.assertEqual(alerts[0]["severity"], "HIGH")


class TestDetectBruteForceWindow(unittest.TestCase):
    """Tests de la fenetre de temps glissante."""

    def test_echecs_hors_fenetre_ignores(self):
        """Des echecs trop anciens (hors fenetre) ne comptent pas."""
        now = datetime.now()
        # 6 echecs il y a 10 minutes (hors fenetre de 5 min = 300s)
        entries = []
        for i in range(6):
            ts_dt = now - timedelta(minutes=10, seconds=i)
            entries.append({
                "timestamp": ts_dt.strftime("%b %d %H:%M:%S"),
                "timestamp_dt": ts_dt,
                "username": "root",
                "ip": "185.220.101.34",
            })
        alerts = detect_brute_force(entries, threshold=5, window_seconds=300)
        self.assertEqual(len(alerts), 0)

    def test_rafale_dans_fenetre_alerte(self):
        """Une rafale dans la fenetre declenche une alerte."""
        now = datetime.now()
        entries = []
        for i in range(6):
            ts_dt = now - timedelta(seconds=i * 10)
            entries.append({
                "timestamp": ts_dt.strftime("%b %d %H:%M:%S"),
                "timestamp_dt": ts_dt,
                "username": "root",
                "ip": "185.220.101.34",
            })
        alerts = detect_brute_force(entries, threshold=5, window_seconds=300)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attempt_count"], 6)

    def test_mixte_dans_et_hors_fenetre(self):
        """Seuls les echecs dans la fenetre sont comptes."""
        now = datetime.now()
        entries = []
        # 3 echecs recurs (dans fenetre)
        for i in range(3):
            ts_dt = now - timedelta(seconds=i * 10)
            entries.append({
                "timestamp": ts_dt.strftime("%b %d %H:%M:%S"),
                "timestamp_dt": ts_dt,
                "username": "root",
                "ip": "185.220.101.34",
            })
        # 3 echecs anciens (hors fenetre)
        for i in range(3):
            ts_dt = now - timedelta(minutes=10, seconds=i)
            entries.append({
                "timestamp": ts_dt.strftime("%b %d %H:%M:%S"),
                "timestamp_dt": ts_dt,
                "username": "root",
                "ip": "185.220.101.34",
            })
        alerts = detect_brute_force(entries, threshold=5, window_seconds=300)
        # Seulement 3 dans la fenetre, sous le seuil de 5
        self.assertEqual(len(alerts), 0)


class TestDetectBruteForceAllowlist(unittest.TestCase):
    """Tests de la liste d'exclusion."""

    def test_ip_allowliste_ignoree(self):
        """Une IP dans l'allowlist est ignoree meme au-dessus du seuil."""
        entries = [_make_entry("10.0.0.50", "root", 10) for _ in range(10)]
        alerts = detect_brute_force(
            entries, threshold=5, allowlist={"10.0.0.50"}
        )
        self.assertEqual(len(alerts), 0)

    def test_ip_non_allowliste_alerte(self):
        """Une IP non dans l'allowlist declenche bien une alerte."""
        entries = [_make_entry("185.220.101.34", "root", 10) for _ in range(6)]
        alerts = detect_brute_force(
            entries, threshold=5, allowlist={"10.0.0.50"}
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "185.220.101.34")

    def test_allowlist_vide_comporte_comme_sans(self):
        """Une allowlist vide ne change rien."""
        entries = [_make_entry("185.220.101.34", "root", 10) for _ in range(6)]
        alerts_sans = detect_brute_force(entries, threshold=5)
        alerts_avec = detect_brute_force(entries, threshold=5, allowlist=set())
        self.assertEqual(len(alerts_sans), len(alerts_avec))


class TestDetectBruteForceSeverity(unittest.TestCase):
    """Tests de la severite."""

    def test_severity_high_sous_10(self):
        """Entre 6 et 9 echecs => severite HIGH."""
        entries = [_make_entry("185.220.101.34", "root", 10) for _ in range(6)]
        alerts = detect_brute_force(entries, threshold=5)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_severity_critical_a_partir_10(self):
        """10 echecs ou plus => severite CRITICAL."""
        entries = [_make_entry("185.220.101.34", "root", 10) for _ in range(10)]
        alerts = detect_brute_force(entries, threshold=5)
        self.assertEqual(alerts[0]["severity"], "CRITICAL")


class TestDetectBruteForceTargetedUsers(unittest.TestCase):
    """Tests des utilisateurs cibles uniques tries."""

    def test_utilisateurs_uniques_triees(self):
        """Les utilisateurs cibles sont uniques et tries."""
        entries = [
            _make_entry("185.220.101.34", "admin", 10),
            _make_entry("185.220.101.34", "root", 20),
            _make_entry("185.220.101.34", "admin", 30),
            _make_entry("185.220.101.34", "test", 40),
        ]
        alerts = detect_brute_force(entries, threshold=3)
        self.assertEqual(alerts[0]["targeted_users"], ["admin", "root", "test"])


if __name__ == "__main__":
    unittest.main()
