"""Tests unitaires pour src/parser.py."""

import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from parser import (
    extract_failed_logins,
    read_log_file,
    _parse_timestamp,
)


class TestReadLogFile(unittest.TestCase):
    """Tests de la fonction read_log_file."""

    def test_fichier_inexistant_retourne_liste_vide(self):
        """Un fichier inexistant ne doit pas planter, retourne liste vide."""
        result = read_log_file("/tmp/ce_fichier_n_existe_pas_xyz.log")
        self.assertEqual(result, [])

    def test_fichier_valide_retourne_lignes(self):
        """Un fichier valide retourne les lignes non vides."""
        import tempfile
        import os
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".log", delete=False, encoding="utf-8"
        ) as f:
            f.write("ligne 1\n\nligne 2\n   \nligne 3\n")
            tmp_path = f.name
        try:
            result = read_log_file(tmp_path)
            self.assertEqual(result, ["ligne 1", "ligne 2", "ligne 3"])
        finally:
            os.unlink(tmp_path)


class TestParseTimestamp(unittest.TestCase):
    """Tests de la fonction _parse_timestamp."""

    def test_timestamp_valide(self):
        """Un horodatage syslog valide est parse correctement."""
        result = _parse_timestamp("Jan 10 04:20:11")
        self.assertIsInstance(result, datetime)
        self.assertEqual(result.month, 1)
        self.assertEqual(result.day, 10)
        self.assertEqual(result.hour, 4)
        self.assertEqual(result.minute, 20)
        self.assertEqual(result.second, 11)

    def test_timestamp_invalide_retourne_none(self):
        """Un horodatage invalide retourne None."""
        self.assertIsNone(_parse_timestamp("not-a-date"))
        self.assertIsNone(_parse_timestamp(""))


class TestExtractFailedLogins(unittest.TestCase):
    """Tests de la fonction extract_failed_logins."""

    def test_ligne_ipv4_valide(self):
        """Une ligne sshd IPv4 classique est parsee."""
        lines = [
            "Jan 10 04:20:11 server sshd[1301]: "
            "Failed password for root from 185.220.101.34 port 51234 ssh2"
        ]
        result = extract_failed_logins(lines)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ip"], "185.220.101.34")
        self.assertEqual(result[0]["username"], "root")
        self.assertEqual(result[0]["timestamp"], "Jan 10 04:20:11")
        self.assertIsInstance(result[0]["timestamp_dt"], datetime)

    def test_ligne_invalid_user(self):
        """Une ligne avec 'invalid user' extrait le nom sans le prefixe."""
        lines = [
            "Jan 10 04:21:25 server sshd[1304]: "
            "Failed password for invalid user admin from 185.220.101.34 "
            "port 51237 ssh2"
        ]
        result = extract_failed_logins(lines)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["username"], "admin")
        self.assertEqual(result[0]["ip"], "185.220.101.34")

    def test_ligne_ipv6_valide(self):
        """Une ligne sshd IPv6 est parsee correctement."""
        lines = [
            "Jan 10 04:22:15 server sshd[1306]: "
            "Failed password for root from 2001:db8::1 port 51239 ssh2"
        ]
        result = extract_failed_logins(lines)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ip"], "2001:db8::1")
        self.assertEqual(result[0]["username"], "root")

    def test_ligne_ipv6_crochets(self):
        """Une ligne sshd IPv6 avec crochets est parsee."""
        lines = [
            "Jan 10 04:22:15 server sshd[1306]: "
            "Failed password for root from [2001:db8::1] port 51239 ssh2"
        ]
        result = extract_failed_logins(lines)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ip"], "2001:db8::1")

    def test_lignes_vides_ignorees(self):
        """Les lignes vides sont ignorees."""
        result = extract_failed_logins(["", "   ", "\n"])
        self.assertEqual(result, [])

    def test_lignes_corrompues_ignorees_sans_crash(self):
        """Les lignes corrompues ne font pas planter le parsing."""
        lines = [
            "ligne totalement corrompue sans mot cle",
            "Jan 10 04:20:11 server sshd[999]: Accepted password for "
            "root from 10.0.0.1 port 22 ssh2",
            "",
            "Jan 10 04:20:11 server sshd[1301]: Failed password for "
            "root from 185.220.101.34 port 51234 ssh2",
        ]
        result = extract_failed_logins(lines)
        # Une seule ligne valide parmi 4
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ip"], "185.220.101.34")

    def test_ligne_sans_port_ignoree(self):
        """Une ligne sans champ port ne matche pas le regex."""
        lines = [
            "Jan 10 04:20:11 server sshd[1301]: "
            "Failed password for root from 185.220.101.34"
        ]
        result = extract_failed_logins(lines)
        self.assertEqual(len(result), 0)

    def test_case_insensitive(self):
        """La detection 'failed password' est insensible a la casse."""
        lines = [
            "JAN 10 04:20:11 server sshd[1301]: FAILED PASSWORD FOR "
            "root from 185.220.101.34 port 51234 ssh2"
        ]
        result = extract_failed_logins(lines)
        self.assertEqual(len(result), 1)


if __name__ == "__main__":
    unittest.main()
