"""Tests for alerts.py webhook module."""
import json
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

import alerts


class TestSendDisabled:
    def test_no_url_returns_false(self):
        with patch.object(alerts, "WEBHOOK_URL", ""):
            assert alerts.send("new_finding_high", "proj", "detail") is False

    def test_event_not_in_list(self):
        with patch.object(alerts, "WEBHOOK_URL", "https://example.com/hook"), \
             patch.object(alerts, "ALERT_EVENTS", {"container_fail"}):
            assert alerts.send("new_finding_high", "proj") is False


class TestSendEnabled:
    def test_sends_json_payload(self):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)

        with patch.object(alerts, "WEBHOOK_URL", "https://example.com/hook"), \
             patch.object(alerts, "ALERT_EVENTS", {"new_finding_high"}), \
             patch("alerts.urllib.request.urlopen", return_value=mock_resp) as mock_open:
            result = alerts.send("new_finding_high", "qemu", "VULN-001 (HIGH)")

        assert result is True
        req = mock_open.call_args[0][0]
        payload = json.loads(req.data)
        assert payload["event"] == "new_finding_high"
        assert payload["project"] == "qemu"
        assert payload["detail"] == "VULN-001 (HIGH)"
        assert req.get_header("Content-type") == "application/json"

    def test_network_error_returns_false(self):
        with patch.object(alerts, "WEBHOOK_URL", "https://example.com/hook"), \
             patch.object(alerts, "ALERT_EVENTS", {"container_fail"}), \
             patch("alerts.urllib.request.urlopen", side_effect=ConnectionError("fail")):
            assert alerts.send("container_fail", "proj") is False
