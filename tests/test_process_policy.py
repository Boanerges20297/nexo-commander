"""Only recognized diagnostic argv are forwarded to remote agents."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
from process_policy import approved

class CommandPolicyTests(unittest.TestCase):
    def test_safe(self):
        for args in (["python", "-V"], ["uname", "-a"],
                     ["docker", "ps"], ["docker", "ps", "-a"],
                     ["git", "status", "--short"]):
            self.assertTrue(approved(args), args)
    def test_read_only_service_docker_inventory(self):
        for args in (["systemctl","is-active","nexo-linux-agent.service"],
                     ["systemctl","is-enabled","nexo-linux-agent.service"],
                     ["docker","ps","--filter","name=nexo","--format",
                      "{{.Names}} {{.Status}}"]):
            self.assertTrue(approved(args,platform="linux"))
        for args in (["systemctl","restart","nexo-linux-agent.service"],
                     ["systemctl","is-active","ssh.service"],
                     ["docker","rm","-f","nexo-gateway"],
                     ["journalctl","--unit=ssh.service","--lines=20",
                      "--no-pager","--output=cat"]):
            self.assertFalse(approved(args,platform="linux"))

    def test_no_shell_or_unclassified_mutation(self):
        for args in (["sh", "-c", "echo hello"],
                     ["python3", "-c", "print(1)"],
                     ["docker", "stop", "another-service"],
                     ["docker", "rm", "-f", "x"],
                     ["git", "-c", "core.fsmonitor=anything", "status"],
                     ["git", "branch", "-D", "main"]):
            self.assertFalse(approved(args), args)

if __name__ == "__main__":
    unittest.main()
