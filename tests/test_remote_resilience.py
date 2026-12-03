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


class RuntimeDiagnostics(unittest.TestCase):
    def test_marker_records_phase_without_credentials(self):
        import nexo_remote_agent as agent
        with tempfile.TemporaryDirectory() as tmp:
            logfile=Path(tmp)/"remote.log"
            executor=agent.ExecutorStatus()
            executor.set("execution")
            agent.write_runtime_marker(logfile,{"instance_id":"fixture-instance",
                "secret":"not-for-diagnostics"},executor,"reconnecting",None)
            state=json.loads(logfile.with_suffix(".runtime.json").read_text())
            self.assertEqual(state["executor_phase"],"execution")
            self.assertEqual(state["heartbeat_state"],"reconnecting")
            self.assertEqual(state["pid"],os.getpid())
            self.assertIsNone(state["last_ok_utc"])
            self.assertNotIn("secret",state)
            self.assertFalse(logfile.with_suffix(".runtime.json.tmp").exists())
            self.assertFalse(logfile.with_suffix(".health.json").exists())
class IndependentHeartbeat(unittest.TestCase):
    def test_heartbeat_continues_while_executor_and_result_are_blocked(self):
        import threading
        import logging
        from unittest.mock import Mock, patch
        import nexo_remote_agent as agent
        stop=threading.Event()
        executing=threading.Event()
        result_wait=threading.Event()
        allow_execution=threading.Event()
        allow_result=threading.Event()
        heartbeat_during_execution=threading.Event()
        heartbeat_during_result=threading.Event()
        delivered=threading.Event()
        manager=Mock()
        identity={"device_id":"test-device","instance_id":"same-instance"}
        job={"job_id":"job-1","action":"read","session_id":"test-session"}
        calls=[]
        def handle(item):
            calls.append(("execution",item["job_id"]))
            executing.set()
            if not allow_execution.wait(3):
                raise RuntimeError("test timeout")
            return {"output":"synthetic","session_id":"test-session"}
        manager.handle.side_effect=handle
        def transport(endpoint,route,secret,**kwargs):
            if route=="/v1/remote/heartbeat":
                calls.append(("heartbeat",kwargs["body"]["instance_id"]))
                if executing.is_set() and not allow_execution.is_set():
                    heartbeat_during_execution.set()
                if result_wait.is_set() and not allow_result.is_set():
                    heartbeat_during_result.set()
                return {"ok":True}
            if route.startswith("/v1/remote/next?"):
                if not executing.is_set():
                    return {"job":job}
                return {"job":None}
            if route=="/v1/remote/result":
                result_wait.set()
                if not allow_result.wait(3):
                    raise RuntimeError("test timeout")
                delivered.set()
                stop.set()
                return {"accepted":True}
            raise AssertionError("unexpected request")
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(agent,"request_json",side_effect=transport), \
             patch.object(agent,"HEARTBEAT_SECONDS",.02), \
             patch.object(agent,"POLL_SECONDS",.01):
            runner=threading.Thread(target=agent.run_agent_loop,
                args=("local","test-secret",identity,Path(tmp)/"remote.log",
                      manager,logging.getLogger("test-nexo")),kwargs={"stop":stop})
            runner.start()
            try:
                self.assertTrue(executing.wait(2))
                self.assertTrue(heartbeat_during_execution.wait(2))
                allow_execution.set()
                self.assertTrue(result_wait.wait(2))
                self.assertTrue(heartbeat_during_result.wait(2))
                allow_result.set()
                self.assertTrue(delivered.wait(2))
            finally:
                stop.set()
                allow_execution.set()
                allow_result.set()
                runner.join(3)
            self.assertFalse(runner.is_alive())
            manager.handle.assert_called_once_with(job)
            manager.close_all.assert_not_called()
            self.assertEqual({v for kind,v in calls if kind=="heartbeat"},{"same-instance"})
            health=json.loads((Path(tmp)/"remote.health.json").read_text())
            self.assertEqual(health["instance_id"],"same-instance")
    def test_failed_initial_registration_does_not_poll_or_fake_health(self):
        import threading
        from unittest.mock import Mock, patch
        import nexo_remote_agent as agent
        stop=threading.Event()
        failed=threading.Event()
        allow_registration=threading.Event()
        polled=threading.Event()
        identity={"device_id":"d","instance_id":"i"}
        manager=Mock()
        log=Mock()
        calls=[]
        def transport(endpoint,route,secret,**kwargs):
            calls.append(route)
            if route=="/v1/remote/heartbeat":
                if not failed.is_set():
                    failed.set()
                    raise TimeoutError("synthetic private detail")
                if not allow_registration.wait(3):
                    raise TimeoutError("test timed out")
                return {"ok":True}
            if route.startswith("/v1/remote/next?"):
                polled.set()
                stop.set()
                return {"job":None,"revoke_all":True}
            raise AssertionError("unexpected request")
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(agent,"request_json",side_effect=transport), \
             patch.object(agent,"RETRY_SECONDS",.01), \
             patch.object(agent,"POLL_SECONDS",.01):
            logfile=Path(tmp)/"remote.log"
            runner=threading.Thread(target=agent.run_agent_loop,
                args=("local","test-secret",identity,logfile,manager,log),
                kwargs={"stop":stop})
            runner.start()
            try:
                self.assertTrue(failed.wait(2))
                self.assertFalse(polled.wait(.08))
                self.assertFalse(logfile.with_suffix(".health.json").exists())
                allow_registration.set()
                self.assertTrue(polled.wait(2))
            finally:
                allow_registration.set()
                stop.set()
                runner.join(3)
            self.assertFalse(runner.is_alive())
            manager.handle.assert_not_called()
            manager.close_all.assert_called_once()
            self.assertNotIn("synthetic private detail",str(log.warning.call_args_list))
    def test_result_retry_does_not_repeat_local_operation(self):
        import threading
        from unittest.mock import Mock, patch
        import nexo_remote_agent as agent
        stop=threading.Event()
        manager=Mock()
        log=Mock()
        manager.handle.return_value={"session_id":"fixture-session","output":"fixture"}
        requests=[]
        delivered=[]
        identity={"device_id":"fixture-device","instance_id":"fixture-instance",
                  "launcher_user":"tester"}
        job={"job_id":"fixture-job","action":"read","session_id":"fixture-session",
             "_recover_result":True}
        def transport(endpoint,route,secret,**kwargs):
            if route=="/v1/remote/heartbeat":
                return {"ok":True}
            if route.startswith("/v1/remote/next?"):
                requests.append(route)
                return {"job":job}
            if route=="/v1/remote/result":
                delivered.append(kwargs["body"])
                if len(delivered)==1:
                    raise TimeoutError("fixture acknowledgement delay")
                stop.set()
                return {"accepted":True}
            raise AssertionError("unexpected route")
        with tempfile.TemporaryDirectory() as tmp, patch.object(agent,"request_json",side_effect=transport), patch.object(agent,"RETRY_SECONDS",.01), patch.object(agent,"POLL_SECONDS",.01):
            runner=threading.Thread(target=agent.run_agent_loop,
                args=("fixture","fixture",identity,Path(tmp)/"remote.log",manager,log),
                kwargs={"stop":stop})
            runner.start()
            try:
                self.assertTrue(stop.wait(3))
            finally:
                stop.set()
                runner.join(3)
            self.assertFalse(runner.is_alive())
        manager.handle.assert_called_once_with(job)
        self.assertEqual(len(requests),1)
        self.assertEqual(len(delivered),2)
        self.assertEqual(delivered[0],delivered[1])
        self.assertTrue(any("without reexecution" in str(call) for call in log.info.call_args_list))
    def test_transport_error_omits_sensitive_details(self):
        from types import SimpleNamespace
        import nexo_remote_agent as agent
        err=SimpleNamespace(code=503,reason="private detail")
        self.assertEqual(agent._transport_error(err),"SimpleNamespace HTTP=503")
        err=TimeoutError("private detail")
        self.assertNotIn("private",agent._transport_error(err))
    def test_loopback_http_presence_during_slow_operation(self):
        import threading
        import logging
        import time
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from unittest.mock import Mock, patch
        import nexo_remote_agent as agent
        stop=threading.Event()
        running=threading.Event()
        received=threading.Event()
        later_heartbeat=threading.Event()
        execution_count=[]
        beats=[]
        manager=Mock()
        ident={"device_id":"synthetic-device","instance_id":"synthetic-instance"}
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def answer(self,payload):
                raw=json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            def do_POST(self):
                data=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path=="/v1/remote/heartbeat":
                    beats.append(data["instance_id"])
                    if running.is_set():
                        later_heartbeat.set()
                    self.answer({"ok":True})
                elif self.path=="/v1/remote/result":
                    self.answer({"accepted":True})
                    received.set()
                    stop.set()
                else:
                    self.send_error(404)
            def do_GET(self):
                if not self.path.startswith("/v1/remote/next?"):
                    self.send_error(404)
                    return
                self.answer({"job":None if execution_count else {
                    "action":"read","job_id":"synthetic-job","session_id":"synthetic-session"}})
        def handle(job):
            execution_count.append(job["job_id"])
            running.set()
            if not later_heartbeat.wait(3):
                raise RuntimeError("heartbeat stalled during execution")
            return {"session_id":"synthetic-session","output":"synthetic result"}
        manager.handle.side_effect=handle
        with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1",0),Handler) as server, \
             patch.object(agent,"HEARTBEAT_SECONDS",.05), \
             patch.object(agent,"POLL_SECONDS",.01):
            listener=threading.Thread(target=server.serve_forever,daemon=True)
            listener.start()
            url="http://127.0.0.1:"+str(server.server_port)
            runner=threading.Thread(target=agent.run_agent_loop,
                args=(url,"synthetic-test-value",ident,Path(tmp)/"remote.log",
                      manager,logging.getLogger("test-nexo-http")),kwargs={"stop":stop})
            runner.start()
            try:
                self.assertTrue(received.wait(5))
            finally:
                stop.set()
                runner.join(3)
                server.shutdown()
                listener.join(3)
            self.assertFalse(runner.is_alive())
            self.assertTrue(later_heartbeat.is_set())
            self.assertEqual(execution_count,["synthetic-job"])
            self.assertGreaterEqual(len(beats),2)
            self.assertEqual(set(beats),{"synthetic-instance"})
            manager.close_all.assert_not_called()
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
        self.assertNotIn("StopRemoteService", code)
        self.assertIn("RemoteHealthAgeSeconds", code)
        self.assertIn("StartRemoteService", code)
        self.assertIn("RemoteTaskDisabled", code)
        self.assertIn("$elapsed -lt 900", code)
    @unittest.skipUnless(os.name=="nt","Windows PowerShell policy integration")
    def test_watchdog_decisions_with_isolated_powershell_fixtures(self):
        import subprocess
        import shutil
        exe=shutil.which("powershell.exe")
        if not exe:
            self.skipTest("PowerShell unavailable")
        code=r"""
$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$tree=[System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path (Get-Location) 'notebook/nexo.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
$wanted=@('RemoteTaskDisabled','RemoteEnsure')
foreach ($node in $tree.FindAll({param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $wanted
},$true)) {
    . ([scriptblock]::Create($node.Extent.Text))
}
function RemoteTaskInfo { return $script:fixtureTask }
function RemoteRunning { return $script:fixtureProcesses }
function RemoteHealthAgeSeconds { return $script:fixtureAge }
function VpnAvailable { return $script:fixtureNetwork }
function StartRemoteService { $script:starts++ }
function StopRemoteService { throw 'Live process must never be terminated by watchdog' }
$remoteWatchdogCooldown=Join-Path $env:TEMP ('nexo-qa-'+[guid]::NewGuid()+'.txt')
$starts=0
function Set-Fixture($state,$enabled,$live,$age,$network) {
    $script:fixtureTask=[pscustomobject]@{State=$state;Settings=[pscustomobject]@{Enabled=$enabled}}
    $script:fixtureProcesses=if ($live) { @([pscustomobject]@{ProcessId=99999}) } else { @() }
    $script:fixtureAge=$age
    $script:fixtureNetwork=$network
}
function Check($expected,$label) {
    RemoteEnsure
    if ($starts -ne $expected) { throw "$label expected $expected got $starts" }
    Write-Output "PASS $label"
}
Set-Fixture 'Running' $true $true 10 $true
Check 0 'healthy'
Set-Fixture 'Running' $true $true 500 $false
Check 0 'reconnecting'
Set-Fixture 'Running' $true $true 500 $true
Check 0 'degraded_live'
Set-Fixture 'Disabled' $false $false $null $true
Check 0 'owner_paused'
Set-Fixture 'Ready' $false $false $null $true
Check 0 'disabled_settings'
Set-Fixture 'Running' $true $false $null $true
Check 0 'task_starting'
Set-Fixture 'Queued' $true $false $null $true
Check 0 'task_queued'
Set-Fixture 'Ready' $true $false $null $true
Check 1 'missing_process'
Check 1 'cooldown'
$script:fixtureTask=$null
Check 1 'not_installed'
"""
        result=subprocess.run([exe,"-NoProfile","-NonInteractive","-Command",code],
            cwd=ROOT,capture_output=True,text=True,errors="replace",timeout=20)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertEqual(result.stdout.count("PASS "),10,result.stdout)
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
