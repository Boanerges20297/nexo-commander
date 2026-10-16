"""Local tests for the persistent terminal session core."""
from pathlib import Path
import os
import sys
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))

import nexo_remote_agent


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
