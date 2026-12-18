"""Tests unitaires pour src/notifier.py (avec unittest.mock)."""

import os
import sys
import unittest
from unittest.mock import patch, MagicMock
import json
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from notifier import send_webhook_alert


class _FakeResponse:
    """Faux objet reponse HTTP pour urlopen."""

    def __init__(self, status=204, body=b""):
        self.status = status
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestSendWebhookAlert(unittest.TestCase):
    """Tests de la fonction send_webhook_alert."""

    def test_soc_webhook_url_non_definie(self):
        """Sans SOC_WEBHOOK_URL, message info et retour False."""
        with patch.dict("os.environ", {}, clear=True):
            with patch("notifier.print") as mock_print:
                result = send_webhook_alert(
                    {"ip": "1.2.3.4", "attempt_count": 6,
                     "targeted_users": [], "first_seen": "now",
                     "severity": "HIGH"},
                    "rapport",
                )
                self.assertFalse(result)
                printed = " ".join(str(c.args[0])
                                   for c in mock_print.call_args_list)
                self.assertNotIn("discord.com", printed)
                self.assertNotIn("webhooks", printed)

    @patch("notifier.os.getenv",
           return_value="https://discord.com/api/webhooks/123/token")
    @patch("notifier.urllib.request.urlopen")
    def test_envoi_reussi_http_204(self, mock_urlopen, mock_getenv):
        """Un envoi reussi retourne True."""
        mock_urlopen.return_value = _FakeResponse(status=204)
        with patch("notifier.print"):
            result = send_webhook_alert(
                {"ip": "1.2.3.4", "attempt_count": 6,
                 "targeted_users": ["root"], "first_seen": "now",
                 "severity": "HIGH"},
                "rapport",
            )
        self.assertTrue(result)
        req = mock_urlopen.call_args[0][0]
        self.assertIn("discord.com", req.full_url)
        data = json.loads(req.data)
        self.assertIn("content", data)
        headers = dict(req.header_items())
        ua_found = any(
            k.lower() == "user-agent" and v == "curl/8.0"
            for k, v in req.header_items()
        )
        self.assertTrue(ua_found, "User-Agent: curl/8.0 absent des headers")

    @patch("notifier.os.getenv",
           return_value="https://discord.com/api/webhooks/123/token")
    @patch("notifier.urllib.request.urlopen")
    def test_troncature_message_long(self, mock_urlopen, mock_getenv):
        """Le champ content est tronque a 1900 caracteres."""
        mock_urlopen.return_value = _FakeResponse(status=204)
        long_report = "x" * 3000
        with patch("notifier.print"):
            send_webhook_alert(
                {"ip": "1.2.3.4", "attempt_count": 6,
                 "targeted_users": [], "first_seen": "now",
                 "severity": "HIGH"},
                long_report,
            )
        req = mock_urlopen.call_args[0][0]
        payload = json.loads(req.data)
        self.assertLessEqual(len(payload["content"]), 1900)

    @patch("notifier.os.getenv",
           return_value="https://discord.com/api/webhooks/123/token")
    @patch("notifier.urllib.request.urlopen")
    @patch("notifier.time_module.sleep")
    def test_erreur_reseau_avec_retries(self, mock_sleep, mock_urlopen,
                                        mock_getenv):
        """Une erreur reseau est retentee avec backoff."""
        mock_urlopen.side_effect = TimeoutError("timeout")
        with patch("notifier.print"):
            result = send_webhook_alert(
                {"ip": "1.2.3.4", "attempt_count": 6,
                 "targeted_users": [], "first_seen": "now",
                 "severity": "HIGH"},
                "rapport",
            )
        self.assertFalse(result)
        self.assertEqual(mock_urlopen.call_count, 3)
        self.assertEqual(mock_sleep.call_count, 2)

    @patch("notifier.os.getenv",
           return_value="https://discord.com/api/webhooks/123/token")
    @patch("notifier.urllib.request.urlopen")
    @patch("notifier.time_module.sleep")
    def test_rate_limit_429_avec_retry_after(self, mock_sleep, mock_urlopen,
                                             mock_getenv):
        """Un code 429 est retente avec lecture de Retry-After."""
        mock_urlopen.side_effect = [
            urllib.error.HTTPError(
                "url", 429, "Too Many Requests",
                {"Retry-After": "2"}, b""
            ),
            _FakeResponse(status=204),
        ]
        with patch("notifier.print"):
            result = send_webhook_alert(
                {"ip": "1.2.3.4", "attempt_count": 6,
                 "targeted_users": [], "first_seen": "now",
                 "severity": "HIGH"},
                "rapport",
            )
        self.assertTrue(result)
        self.assertEqual(mock_urlopen.call_count, 2)
        mock_sleep.assert_called_with(2)

    @patch("notifier.os.getenv",
           return_value="https://discord.com/api/webhooks/123/token")
    @patch("notifier.urllib.request.urlopen")
    def test_erreur_http_403_sans_retry(self, mock_urlopen, mock_getenv):
        """Une erreur HTTP 403 n'est pas retentee."""
        mock_urlopen.side_effect = urllib.error.HTTPError(
            "url", 403, "Forbidden", {}, b""
        )
        with patch("notifier.print") as mock_print:
            result = send_webhook_alert(
                {"ip": "1.2.3.4", "attempt_count": 6,
                 "targeted_users": [], "first_seen": "now",
                 "severity": "HIGH"},
                "rapport",
            )
        self.assertFalse(result)
        self.assertEqual(mock_urlopen.call_count, 1)
        printed = " ".join(str(c.args[0])
                           for c in mock_print.call_args_list)
        self.assertNotIn("123", printed)
        self.assertNotIn("token", printed.lower())

    @patch("notifier.os.getenv",
           return_value="https://discord.com/api/webhooks/123/token")
    @patch("notifier.urllib.request.urlopen")
    @patch("notifier.time_module.sleep")
    def test_urlerror_apres_retries(self, mock_sleep, mock_urlopen,
                                    mock_getenv):
        """URLError persistant apres 3 tentatives retourne False."""
        mock_urlopen.side_effect = urllib.error.URLError(
            "connexion refusee")
        with patch("notifier.print"):
            result = send_webhook_alert(
                {"ip": "1.2.3.4", "attempt_count": 6,
                 "targeted_users": [], "first_seen": "now",
                 "severity": "HIGH"},
                "rapport",
            )
        self.assertFalse(result)
        self.assertEqual(mock_urlopen.call_count, 3)


if __name__ == "__main__":
    unittest.main()
