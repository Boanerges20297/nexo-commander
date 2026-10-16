"""Static deployment contract for NEXO Remote 0.8."""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]


class RemoteDeployment(unittest.TestCase):
    def test_remote_overlay_enables_both_gateway_and_agenthub(self):
        text=(ROOT/"compose.remote.yaml").read_text(encoding="utf-8")
        self.assertIn("gateway:",text)
        self.assertIn("agenthub:",text)
        self.assertEqual(text.count("NEXO_REMOTE_TERMINAL_ENABLED"),2)

    def test_linux_service_is_resident_and_non_elevating(self):
        text=(ROOT/"systemd"/"nexo-remote.service").read_text(encoding="utf-8")
        self.assertIn("User=nexo-agent",text)
        self.assertIn("Restart=on-failure",text)
        self.assertIn("NoNewPrivileges=yes",text)
        self.assertIn("--service",text)

    def test_linux_cli_has_help_and_remote_surface(self):
        text=(ROOT/"scripts"/"nexo").read_text(encoding="utf-8")
        for value in (
            "nexo help [remote]",
            "nexo remote status",
            "nexo remote start",
            "nexo remote stop",
            "nexo remote restart",
            "nexo remote logs",
            "nexo remote audit",
            "nexo remote console",
            "nexo audit",
        ):
            self.assertIn(value,text)


if __name__=="__main__":
    unittest.main()
