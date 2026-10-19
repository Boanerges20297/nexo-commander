"""Regression checks for ST Windows remote-agent recovery and heartbeat proof."""
from pathlib import Path
import json
import os
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from nexo_remote_agent import write_heartbeat_marker

PS1 = (ROOT / "notebook" / "nexo.ps1").read_text(encoding="utf-8")


class RemoteHealthMarker(unittest.TestCase):
    def test_confirmed_roundtrip_updates_atomic_marker(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "remote.log"
            write_heartbeat_marker(
                log, device_id="device-1", instance_id="instance-1", now=1000)
            path = Path(d) / "remote.health.json"
            self.assertTrue(path.exists())
            record = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(record["last_ok_utc"], 1000)
            self.assertEqual(record["device_id"], "device-1")
            self.assertEqual(record["instance_id"], "instance-1")
            self.assertFalse(Path(d, "remote.health.json.tmp").exists())
            write_heartbeat_marker(
                log, device_id="device-1", instance_id="instance-2", now=1020)
            self.assertEqual(json.loads(path.read_text())["instance_id"], "instance-2")
            self.assertEqual(json.loads(path.read_text())["last_ok_utc"], 1020)

    def test_health_marker_is_not_a_credential(self):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "remote.log"
            write_heartbeat_marker(
                log, device_id="device-1", instance_id="instance-1", now=2000)
            contents = Path(d, "remote.health.json").read_text()
            for name in ("secret", "password", "token", "authorization", "private_key"):
                self.assertNotIn(name, contents.casefold())


class WindowsRemoteResilience(unittest.TestCase):
    def test_watchdog_survives_shell_exit_and_is_low_privilege(self):
        for token in (
            "$watchdogTask='NEXORemoteWatchdog'",
            "New-ScheduledTaskTrigger -Once",
            "-RepetitionInterval (New-TimeSpan -Minutes 1)",
            "-LogonType Interactive -RunLevel Limited",
            "Register-ScheduledTask -TaskName $watchdogTask",
            "Unregister-ScheduledTask -TaskName $watchdogTask",
            "'ensure' { RemoteEnsure }",
            "'doctor' { WireGuardDiagnostic; RemoteStatus; RemoteLogs }",
        ):
            with self.subTest(token=token):
                self.assertIn(token, PS1)

    def test_watchdog_and_remote_terminal_are_windowless(self):
        task = PS1.split("function InstallRemoteWatchdog {", 1)[1].split(
            "function RemoteTaskInfo {", 1)[0]
        self.assertIn("$w=PythonWindow", task)
        self.assertIn("New-ScheduledTaskAction -Execute $w", task)
        self.assertIn(r"notebook\nexo_watchdog.py", task)
        self.assertNotIn("New-ScheduledTaskAction -Execute $psexe", task)
        terminal = (ROOT / "scripts" / "nexo_remote_agent.py").read_text(encoding="utf-8")
        self.assertIn('getattr(subprocess, "CREATE_NO_WINDOW", 0)', terminal)

    def test_watchdog_child_uses_create_no_window_and_keeps_ensure(self):
        import importlib.util
        from types import SimpleNamespace
        from unittest.mock import patch

        path = ROOT / "notebook" / "nexo_watchdog.py"
        spec = importlib.util.spec_from_file_location("nexo_watchdog_test", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with patch.object(module.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
             patch.object(module.subprocess, "run",
                          return_value=SimpleNamespace(returncode=0)) as run:
            self.assertEqual(module.main(), 0)
        self.assertEqual(run.call_args.kwargs["creationflags"], 0x08000000)
        self.assertEqual(run.call_args.kwargs["timeout"], 50)
        self.assertEqual(run.call_args.args[0][-2:], ["remote", "ensure"])
        self.assertEqual(run.call_args.kwargs["stdin"], module.subprocess.DEVNULL)

    def test_dropped_vpn_does_not_cause_restart_storm(self):
        code = PS1.split("function RemoteEnsure {", 1)[1].split(
            "function InstallRemoteWatchdog", 1
        )[0]
        self.assertIn("if (-not (VpnAvailable))", code)
        self.assertLess(code.index("if (-not (VpnAvailable))"),
                        code.index("StopRemoteService"))
        self.assertIn("RemoteHealthAgeSeconds", code)
        self.assertIn("StartRemoteService", code)
        self.assertIn("$elapsed -lt 900", code)  # restart cooldown

    def test_windows_cli_remains_diagnostic_not_vpn_controller(self):
        for token in (
            "Get-NetAdapter",
            "Get-NetIPAddress",
            "WireGuardDiagnostic",
            "$remoteHealth=Join-Path $homeDir 'remote.health.json'",
        ):
            self.assertIn(token, PS1)
        for forbidden in (
            "Disable-NetAdapter",
            "Remove-NetIPAddress",
            "Set-NetFirewallRule",
            "wireguard /uninstalltunnelservice",
        ):
            self.assertNotIn(forbidden, PS1)


if __name__ == "__main__":
    unittest.main()
