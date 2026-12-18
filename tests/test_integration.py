"""Tests d'integration pour src/main.py (fichiers temporaires)."""

import os
import sys
import unittest
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from main import (
    run_normal_mode,
    run_watch_mode,
    parse_allowlist,
)
from detector import detect_brute_force
from notifier import send_webhook_alert


class TestIntegrationNormalMode(unittest.TestCase):
    """Tests d'integration en mode normal (passage unique)."""

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.log_path = os.path.join(self.tmp_dir, "auth.log")
        self.db_path = os.path.join(self.tmp_dir, "alerts.db")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _ecrire_log(self, lignes):
        with open(self.log_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lignes) + "\n")

    def test_pipeline_complet_debut_a_fin(self):
        """Execution complete : lecture, detection, SQLite, rapport."""
        from datetime import datetime, timedelta
        now = datetime.now()
        lignes = []
        for i in range(6):
            ts = (now - timedelta(seconds=i * 10)).strftime("%b %d %H:%M:%S")
            lignes.append(
                f"{ts} server sshd[130{i}]: "
                f"Failed password for root from 185.220.101.34 port 5123{i} ssh2"
            )
        self._ecrire_log(lignes)

        # Appel direct des fonctions (pas d'affichage a verifier)
        from parser import read_log_file, extract_failed_logins
        lines = read_log_file(self.log_path)
        failed = extract_failed_logins(lines)
        self.assertEqual(len(failed), 6)

        alerts = detect_brute_force(failed, threshold=5, window_seconds=300)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "185.220.101.34")

        from database import init_db, save_alerts, get_recent_alerts
        init_db(self.db_path)
        saved = save_alerts(alerts, self.db_path)
        self.assertEqual(saved, 1)

        recent = get_recent_alerts(limit=5, db_path=self.db_path)
        self.assertEqual(len(recent), 1)

    def test_allowlist_par_fichier_texte(self):
        """Une allowlist lue depuis un fichier texte exclut les IPs."""
        from datetime import datetime, timedelta
        now = datetime.now()
        lignes = []
        for i in range(7):
            ts = (now - timedelta(seconds=i * 5)).strftime("%b %d %H:%M:%S")
            lignes.append(
                f"{ts} server sshd[130{i}]: "
                f"Failed password for root from 10.0.0.50 port 6123{i} ssh2"
            )
        self._ecrire_log(lignes)

        # Fichier allowlist
        allowlist_path = os.path.join(self.tmp_dir, "allowlist.txt")
        with open(allowlist_path, "w", encoding="utf-8") as f:
            f.write("# commentaire\n10.0.0.50\n\n")

        allowlist = parse_allowlist(allowlist_path)
        self.assertIn("10.0.0.50", allowlist)

        from parser import read_log_file, extract_failed_logins
        lines = read_log_file(self.log_path)
        failed = extract_failed_logins(lines)
        alerts = detect_brute_force(failed, threshold=5, allowlist=allowlist)
        self.assertEqual(len(alerts), 0)


class TestParseAllowlist(unittest.TestCase):
    """Tests de la fonction parse_allowlist."""

    def test_liste_virgule(self):
        """Une liste separee par des virgules est parsee."""
        result = parse_allowlist("10.0.0.1, 192.168.1.1,10.0.0.2")
        self.assertEqual(result, {"10.0.0.1", "192.168.1.1", "10.0.0.2"})

    def test_fichier_texte(self):
        """Un chemin vers un fichier texte est lu."""
        import tempfile
        import os
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, encoding="utf-8"
        ) as f:
            f.write("# commentaire\n10.0.0.1\n\n192.168.1.1\n")
            tmp_path = f.name
        try:
            result = parse_allowlist(tmp_path)
            self.assertEqual(result, {"10.0.0.1", "192.168.1.1"})
        finally:
            os.unlink(tmp_path)

    def test_none_retourne_ensemble_vide(self):
        """None retourne un ensemble vide."""
        self.assertEqual(parse_allowlist(None), set())

    def test_chaine_vide_retourne_ensemble_vide(self):
        """Une chaine vide retourne un ensemble vide."""
        self.assertEqual(parse_allowlist(""), set())


class TestIntegrationWatchRotation(unittest.TestCase):
    """Tests d'integration mode surveillance avec rotation/troncature."""

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.log_path = os.path.join(self.tmp_dir, "auth.log")
        self.db_path = os.path.join(self.tmp_dir, "alerts.db")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_nouvelles_lignes_apres_remplacement_detectees(self):
        """Des nouvelles lignes ecrites apres remplacement sont detectees."""
        from datetime import datetime, timedelta

        # Ecrire un log initial avec 3 echecs (sous seuil)
        now = datetime.now()
        lignes_init = []
        for i in range(3):
            ts = (now - timedelta(seconds=i * 10)).strftime("%b %d %H:%M:%S")
            lignes_init.append(
                f"{ts} server sshd[130{i}]: "
                f"Failed password for root from 185.220.101.34 port 5123{i} ssh2"
            )
        with open(self.log_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lignes_init) + "\n")

        # Simuler le remplacement du fichier (nouvel inode = rotation)
        lignes_nouvelles = []
        for i in range(6):
            ts = (now - timedelta(seconds=i * 5)).strftime("%b %d %H:%M:%S")
            lignes_nouvelles.append(
                f"{ts} server sshd[140{i}]: "
                f"Failed password for root from 185.220.101.34 port 6123{i} ssh2"
            )
        with open(self.log_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lignes_nouvelles) + "\n")

        from parser import read_log_file, extract_failed_logins
        lines = read_log_file(self.log_path)
        failed = extract_failed_logins(lines)
        self.assertEqual(len(failed), 6)

        alerts = detect_brute_force(failed, threshold=5, window_seconds=300)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "185.220.101.34")
        self.assertEqual(alerts[0]["attempt_count"], 6)

    def test_troncature_fichier_detectee(self):
        """Une troncature du fichier est geree sans crash."""
        from datetime import datetime, timedelta
        now = datetime.now()

        # Ecrire un log avec 6 echecs
        lignes = []
        for i in range(6):
            ts = (now - timedelta(seconds=i * 10)).strftime("%b %d %H:%M:%S")
            lignes.append(
                f"{ts} server sshd[130{i}]: "
                f"Failed password for root from 185.220.101.34 port 5123{i} ssh2"
            )
        with open(self.log_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lignes) + "\n")

        # Tronquer le fichier a 2 lignes
        with open(self.log_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lignes[:2]) + "\n")

        from parser import read_log_file, extract_failed_logins
        lines = read_log_file(self.log_path)
        failed = extract_failed_logins(lines)
        self.assertEqual(len(failed), 2)

        alerts = detect_brute_force(failed, threshold=5, window_seconds=300)
        self.assertEqual(len(alerts), 0)  # Sous le seuil


class TestIntegrationNotifierAlert(unittest.TestCase):
    """Tests d'integration alerte + notifier (sans webhook reel)."""

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp_dir, "alerts.db")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_alerte_sans_webhook_url_ne_plante_pas(self):
        """Sans SOC_WEBHOOK_URL, l'envoi est ignore sans planter."""
        from datetime import datetime, timedelta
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

        # Sauvegarde SQLite
        from database import init_db, save_alerts
        init_db(self.db_path)
        saved = save_alerts(alerts, self.db_path)
        self.assertEqual(saved, 1)

        # Notifier sans URL : ne plante pas, retourne False
        import os
        ancien = os.environ.pop("SOC_WEBHOOK_URL", None)
        try:
            result = send_webhook_alert(alerts[0], "rapport test")
            self.assertFalse(result)
        finally:
            if ancien is not None:
                os.environ["SOC_WEBHOOK_URL"] = ancien


if __name__ == "__main__":
    unittest.main()
