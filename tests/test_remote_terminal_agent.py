"""Local tests for the persistent terminal session core."""
from pathlib import Path
import os
import sys
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))

import nexo_remote_agent


class InputAcknowledgement(unittest.TestCase):
    def test_partial_pipe_write_never_reports_full_delivery(self):
        from unittest.mock import MagicMock
        session=nexo_remote_agent.TerminalSession.__new__(nexo_remote_agent.TerminalSession)
        session.id="test"
        session.proc=MagicMock()
        session.proc.poll.return_value=None
        session._posix_master=None
        session.proc.stdin.write.return_value=2
        result=session.write("echo safe")
        self.assertEqual(result["accepted_bytes"],2)
        self.assertIn("error",result)
        session.proc.stdin.write.assert_called_once_with(b"echo safe")
    def test_full_pipe_write_reports_exact_utf8_bytes(self):
        from unittest.mock import MagicMock
        session=nexo_remote_agent.TerminalSession.__new__(nexo_remote_agent.TerminalSession)
        session.id="test"
        session.proc=MagicMock()
        session.proc.poll.return_value=None
        session._posix_master=None
        session.proc.stdin.write.return_value=3
        result=session.write("a\u00e9")
        self.assertEqual(result["accepted_bytes"],3)
        self.assertNotIn("error",result)
class SessionRetention(unittest.TestCase):
    def setUp(self):
        from unittest.mock import Mock
        import threading
        self.agent=nexo_remote_agent
        self.manager=self.agent.SessionManager()
        self.session=self.agent.TerminalSession.__new__(self.agent.TerminalSession)
        self.session.id="fixture-session"
        self.session.created=100
        self.session.last_used=100
        self.session.last_io=100
        self.session.expires_at=None
        self.session.preserve=True
        self.session._lock=threading.Lock()
        self.session._buffer=bytearray()
        self.session._posix_master=None
        self.session.dropped_bytes=0
        self.session.proc=Mock()
        self.session.proc.poll.return_value=None
        self.session.close=Mock()
        self.manager.sessions[self.session.id]=self.session
    def cleanup_at(self,stamp):
        from unittest.mock import patch
        with patch.object(self.agent.time,"monotonic",return_value=stamp):
            self.manager.cleanup()
    def test_session_survives_former_30_minute_boundary(self):
        self.cleanup_at(1901)
        self.assertIn(self.session.id,self.manager.sessions)
        self.session.close.assert_not_called()
    def test_idle_retention_expires_at_60_minutes(self):
        self.cleanup_at(3699)
        self.assertIn(self.session.id,self.manager.sessions)
        self.cleanup_at(3700)
        self.assertNotIn(self.session.id,self.manager.sessions)
        self.session.close.assert_called_once()
        self.assertEqual(self.manager.expired[self.session.id][1],"retention_expired")
    def test_polling_does_not_extend_retention(self):
        from unittest.mock import patch
        with patch.object(self.agent.time,"monotonic",return_value=3699):
            result=self.manager.handle({"action":"read","session_id":self.session.id})
        self.assertEqual(result["output"],"")
        self.assertEqual(self.session.last_io,100)
        self.cleanup_at(3700)
        self.assertNotIn(self.session.id,self.manager.sessions)
    def test_output_activity_extends_retention_but_not_absolute_limit(self):
        from unittest.mock import patch
        with patch.object(self.agent.time,"monotonic",return_value=3500):
            self.session._append(b"fixture")
        self.cleanup_at(3700)
        self.assertIn(self.session.id,self.manager.sessions)
        self.session.last_io=14499
        self.cleanup_at(14500)
        self.assertEqual(self.manager.expired[self.session.id][1],"maximum_age")
    def test_expired_privileged_lease_takes_precedence(self):
        from unittest.mock import patch
        self.session.expires_at=1000
        self.session.last_io=120
        with patch.object(self.agent.time,"time",return_value=1000):
            self.cleanup_at(121)
        self.session.close.assert_called_once()
        self.assertEqual(self.manager.expired[self.session.id][1],"lease_expired")
    def test_expired_session_reports_reason(self):
        from unittest.mock import patch
        self.cleanup_at(3700)
        with patch.object(self.agent.time,"monotonic",return_value=3701):
            result=self.manager.handle({"action":"read","session_id":self.session.id})
        self.assertEqual(result["status"],"session_expired")
        self.assertEqual(result["reason"],"retention_expired")
        self.cleanup_at(4000)
        self.assertNotIn(self.session.id,self.manager.expired)
    def test_buffer_overflow_is_visible_and_bounded(self):
        from unittest.mock import patch
        with patch.object(self.agent,"MAX_BUFFER",8):
            self.session._append(b"0123456789")
            result=self.session.read()
        self.assertEqual(result["output"],"23456789")
        self.assertEqual(result["dropped_bytes_total"],2)
        self.assertFalse(result["truncated_pending"])
    def test_exited_shell_final_output_is_kept_temporarily(self):
        self.session.proc.poll.return_value=0
        self.session._buffer.extend(b"final fixture")
        self.cleanup_at(399)
        self.assertIn(self.session.id,self.manager.sessions)
        self.cleanup_at(400)
        self.assertEqual(self.manager.expired[self.session.id][1],"process_exited")
    def test_legacy_session_retention_unchanged(self):
        self.session.preserve=False
        self.cleanup_at(1901)
        self.assertEqual(self.manager.expired[self.session.id][1],"idle_expired")
@unittest.skipUnless(os.name=="nt","Windows PowerShell integration")
class WindowsRetainedTerminal(unittest.TestCase):
    def test_real_shell_keeps_state_after_former_idle_limit(self):
        import shutil
        if not shutil.which("powershell.exe"):
            self.skipTest("PowerShell unavailable")
        manager=nexo_remote_agent.SessionManager()
        try:
            started=manager.handle({"action":"start","_preserve_session":True})
            sid=started["session_id"]
            session=manager.sessions[sid]
            self.assertTrue(session.preserve)
            first="$nexoFixture = 'persistent-value'; Write-Output ('READY_' + 'QA')\r\n"
            self.assertEqual(manager.handle({"action":"input","session_id":sid,
                "data":first})["accepted_bytes"],len(first.encode()))
            def wait_output(marker):
                end=time.monotonic()+6
                accumulated=""
                while time.monotonic()<end:
                    result=manager.handle({"action":"read","session_id":sid})
                    self.assertNotIn("error",result)
                    accumulated+=result["output"]
                    if marker in accumulated:
                        return
                    time.sleep(.04)
                self.fail("Expected fixture marker not received")
            wait_output("READY_QA")
            session.last_io=time.monotonic()-1901
            session.last_used=session.last_io
            manager.cleanup()
            self.assertIs(manager.sessions[sid],session)
            self.assertEqual(session.proc.pid,started["pid"])
            second="Write-Output ($nexoFixture + '_QA')\r\n"
            self.assertEqual(manager.handle({"action":"input","session_id":sid,
                "data":second})["accepted_bytes"],len(second.encode()))
            wait_output("persistent-value_QA")
            closed=manager.handle({"action":"close","session_id":sid})
            self.assertTrue(closed["closed"])
            self.assertTrue(session.proc.stdin.closed)
            self.assertTrue(session.proc.stdout.closed)
        finally:
            manager.close_all()
@unittest.skipIf(os.name=="nt","POSIX PTY tests run in the isolated Linux test image")
class PersistentTerminal(unittest.TestCase):
    def setUp(self):
        self.manager=nexo_remote_agent.SessionManager()

    def tearDown(self):
        self.manager.close_all()

    def read_until(self,sid,needle,timeout=3):
        end=time.time()+timeout
        text=""
        while time.time()<end:
            result=self.manager.handle({"action":"read","session_id":sid})
            text+=result.get("output","")
            if needle in text:
                return text
            time.sleep(0.05)
        self.fail("terminal output missing %r; got %r"%(needle,text))

    def test_shell_persists_between_inputs(self):
        started=self.manager.handle({"action":"start"})
        sid=started["session_id"]
        self.manager.handle({
            "action":"input","session_id":sid,
            "data":"NEXO_VAR=persistiu\n"
        })
        self.manager.handle({
            "action":"input","session_id":sid,
            "data":"printf '__NEXO_%s__\\n' \"$NEXO_VAR\"\n"
        })
        output=self.read_until(sid,"__NEXO_persistiu__")
        self.assertIn("__NEXO_persistiu__",output)

    def test_shell_inherits_launcher_uid(self):
        started=self.manager.handle({"action":"start"})
        sid=started["session_id"]
        marker="__UID_%s__"%os.geteuid()
        self.manager.handle({
            "action":"input","session_id":sid,
            "data":"printf '__UID_%s__\\n' \"$(id -u)\"\n"
        })
        output=self.read_until(sid,marker)
        self.assertIn(marker,output)

    def test_close_removes_session(self):
        started=self.manager.handle({"action":"start"})
        sid=started["session_id"]
        closed=self.manager.handle({"action":"close","session_id":sid})
        self.assertTrue(closed["closed"])
        missing=self.manager.handle({"action":"read","session_id":sid})
        self.assertIn("não encontrada",missing["error"])


if __name__=="__main__":
    unittest.main()
