"""Linux diagnostic executor: exact argument policy and host safety checks."""
from pathlib import Path
from unittest.mock import patch
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "gateway"))

import nexo_linux_diagnostics as diagnostics
from process_policy import approved as gateway_approved


class LinuxDiagnosticsTests(unittest.TestCase):
    def test_linux_commands_are_all_accepted_at_gateway(self):
        for argv in diagnostics.LINUX_COMMANDS:
            self.assertTrue(gateway_approved(list(argv), platform="linux"), argv)

    def test_service_and_docker_inspection_only(self):
        valid = [
            ["systemctl", "is-active", "nexo-linux-agent.service"],
            ["systemctl", "is-enabled", "nexo-linux-agent.service"],
            ["journalctl", "--unit=nexo-linux-agent.service", "--lines=20",
             "--no-pager", "--output=cat"],
            ["docker", "ps", "--filter", "name=nexo", "--format",
             "{{.Names}} {{.Status}}"],
            ["docker", "ps"],
        ]
        for argv in valid:
            self.assertTrue(diagnostics.allowed(argv), argv)

    def test_mutations_and_argument_substitution_are_blocked(self):
        examples = [
            ["systemctl", "restart", "nexo-linux-agent.service"],
            ["systemctl", "is-active", "ssh.service"],
            ["journalctl", "--unit=ssh.service", "--lines=20",
             "--no-pager", "--output=cat"],
            ["docker", "exec", "-it", "nexo-gateway", "sh"],
            ["docker", "stop", "nexo-gateway"],
            ["docker", "ps", "--format", "{{json .}}"],
            ["git", "status", "--porcelain=v2", "--untracked-files=all"],
            ["git", "log", "--output=/etc/cron.d/probe"],
            ["git", "-c", "core.fsmonitor=/bin/sh", "status"],
            ["python3", "-c", "print('root')"],
            ["sh", "-c", "id"], ["sudo", "-n", "true"],
        ]
        for argv in examples:
            self.assertFalse(diagnostics.allowed(argv), argv)
            with self.assertRaises(ValueError):
                diagnostics.run_diagnostic(argv, Path("/opt/nexo-commander"), 3)

    def test_fixed_environment_and_argv_not_shell(self):
        class Completed:
            returncode = 0
            stdout = "active\n"
            stderr = ""
        with patch.object(diagnostics.subprocess, "run", return_value=Completed()) as run:
            result = diagnostics.run_diagnostic(
                ["systemctl", "is-active", "nexo-linux-agent.service"],
                Path("/opt/nexo-commander"), 4)
            self.assertEqual(result["stdout"], "active\n")
            self.assertEqual(result["exit_code"], 0)
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["systemctl", "is-active", "nexo-linux-agent.service"])
            self.assertIs(kwargs["shell"], False)
            self.assertEqual(kwargs["cwd"], "/opt/nexo-commander")
            self.assertEqual(kwargs["timeout"], 4)
            self.assertEqual(kwargs["env"]["DOCKER_HOST"], "unix:///var/run/docker.sock")
            self.assertEqual(kwargs["env"]["GIT_CONFIG_VALUE_0"], "false")
            self.assertNotIn("BASH_ENV", kwargs["env"])

    def test_no_arbitrary_host_workdir_or_timeout(self):
        cmd = ["systemctl", "is-active", "nexo-linux-agent.service"]
        with self.assertRaises(ValueError):
            diagnostics.run_diagnostic(cmd, Path("/tmp"), 5)
        for timeout in (0, 13, -1, True, "3"):
            with self.assertRaises(ValueError):
                diagnostics.run_diagnostic(["uname", "-s"], Path("/opt/nexo-commander"),
                                           timeout)

    def test_large_output_is_clipped(self):
        class Completed:
            returncode = 0
            stdout = "x" * 15000
            stderr = "y" * 3000
        with patch.object(diagnostics.subprocess, "run", return_value=Completed()):
            result = diagnostics.run_diagnostic(["uname", "-s"],
                                                Path("/opt/nexo-commander"), 4)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["stdout"]), 12000)
        self.assertEqual(len(result["stderr"]), 2000)

    def test_linux_only_disallowed_on_windows(self):
        self.assertFalse(gateway_approved(
            ["systemctl", "is-active", "nexo-linux-agent.service"], platform="Windows"))
        self.assertFalse(gateway_approved(["uname", "-a"], platform="Windows"))
        self.assertTrue(gateway_approved(["git", "status"], platform="Windows"))


if __name__ == "__main__":
    unittest.main()
