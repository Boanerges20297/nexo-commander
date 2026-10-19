"""Static contract for the user-facing Windows NEXO CLI."""
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
CLI=(ROOT/"notebook"/"nexo.ps1").read_text(encoding="utf-8")


class WindowsCliSurface(unittest.TestCase):
    def test_help_aliases_exist(self):
        for token in ("'help'","'-help'","'--help'","'/?'","'commands'"):
            self.assertIn(token,CLI)

    def test_remote_service_commands_exist(self):
        for phrase in (
            "nexo remote install",
            "nexo remote status",
            "nexo remote start",
            "nexo remote stop",
            "nexo remote restart",
            "nexo remote logs",
            "nexo remote audit",
            "nexo remote console",
            "nexo remote uninstall",
        ):
            self.assertIn(phrase,CLI)

    def test_remote_is_resident_task_not_foreground_requirement(self):
        self.assertIn("Register-ScheduledTask",CLI)
        self.assertIn("New-ScheduledTaskTrigger -AtLogOn",CLI)
        self.assertIn("-RunLevel Limited",CLI)
        self.assertIn("--service",CLI)

    def test_update_reloads_new_script_before_reinstalling_watchdog(self):
        updater = CLI.split("        'update' {", 1)[1].split("        default {", 1)[0]
        post = CLI.split("        'post-update' {", 1)[1].split("        'update' {", 1)[0]
        self.assertIn("& $powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $launcher 'post-update'", updater)
        self.assertIn("if ($LASTEXITCODE -ne 0)", updater)
        self.assertNotIn("InstallRemoteTask", updater)
        self.assertIn("TestCode", post)
        self.assertIn("InstallRemoteTask", post)
        self.assertIn("StopRemoteService; StartRemoteService", post)

    def test_existing_agent_commands_remain(self):
        self.assertIn("'audit' { OpenAudit }",CLI)
        for command in (
            "'start' { StartAgent }",
            "'stop' { StopAgent }",
            "'restart' { StopAgent; StartAgent }",
            "'control' { ControlGrant }",
            "'update' {",
            "'restore' {",
        ):
            self.assertIn(command,CLI)


if __name__=="__main__":
    unittest.main()
