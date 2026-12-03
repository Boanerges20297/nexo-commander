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
        self.assertIn("if (-not $pausedBefore) { StopRemoteService; StartRemoteService -Resume }", post)

    def test_pause_persists_and_only_explicit_start_resumes(self):
        stop=CLI.split("function StopRemoteService {",1)[1].split("function RemoveRemoteTask",1)[0]
        start=CLI.split("function StartRemoteService(",1)[1].split("function StopRemoteService",1)[0]
        install=CLI.split("function InstallRemoteTask {",1)[1].split("function StartRemoteService",1)[0]
        self.assertLess(stop.index("Disable-ScheduledTask"),stop.index("Stop-ScheduledTask"))
        self.assertLess(start.index("if (-not $Resume)"),start.index("Enable-ScheduledTask"))
        self.assertIn("if ($paused) { $settings.Enabled=$false }",install)
        self.assertIn("'start' { StartRemoteService -Resume }",CLI)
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
