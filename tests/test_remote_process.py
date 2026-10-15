"""Regression tests for the opt-in NEXO process runner."""
from pathlib import Path
import json
import sys
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"notebook"))
import project_files
import remote_process


class ProcessConsent(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.base=Path(self.tmp.name)
        self.previous=(project_files.ROOT,remote_process.HOME,
                       remote_process.GRANT,remote_process.AUDIT)
        (self.base/"Desktop").mkdir()
        project_files.ROOT=self.base/"Desktop"/"Projetos"
        project_files.ensure_workspace()
        remote_process.HOME=self.base/"state"
        remote_process.GRANT=remote_process.HOME/"grant.json"
        remote_process.AUDIT=remote_process.HOME/"audit.jsonl"
        remote_process.HOME.mkdir()

    def tearDown(self):
        (project_files.ROOT,remote_process.HOME,
         remote_process.GRANT,remote_process.AUDIT)=self.previous
        self.tmp.cleanup()

    def grant(self,expires_at):
        remote_process.GRANT.write_text(json.dumps({
            "capability":"process","expires_at":expires_at
        }),encoding="utf-8")

    def test_rejects_when_disabled_by_default(self):
        result=remote_process.run([sys.executable,"-c","print('bad')"])
        self.assertIn("error",result)
        self.assertIn("denied",remote_process.AUDIT.read_text())

    def test_expired_grant_is_not_enough(self):
        self.grant(int(time.time())-5)
        self.assertIn("error",remote_process.run([sys.executable,"-V"]))

    def test_bounded_run_with_active_grant(self):
        self.grant(int(time.time())+60)
        result=remote_process.run([sys.executable,"-c","print('NEXO_OK')"])
        self.assertEqual(result.get("exit_code"),0,result)
        self.assertIn("NEXO_OK",result["output"])
        self.assertFalse(result["truncated"])
        self.assertNotIn("NEXO_OK",remote_process.AUDIT.read_text())

    def test_malformed_arguments_and_invalid_path(self):
        self.grant(int(time.time())+60)
        for argv in ([""],["valid","\x00bad"],"echo hi",[],[1]):
            self.assertIn("error",remote_process.run(argv),argv)
        self.assertIn("error",remote_process.run([sys.executable],workdir="../outside"))
        self.assertIn("error",remote_process.run([sys.executable],timeout_seconds=0))
        self.assertIn("error",remote_process.run([sys.executable],timeout_seconds=True))

    def test_output_bounded_in_memory(self):
        self.grant(int(time.time())+60)
        result=remote_process.run([
            sys.executable,"-c","import sys;sys.stdout.write('Z'*30000)"
        ])
        self.assertEqual(result.get("exit_code"),0,result)
        self.assertTrue(result["truncated"])
        self.assertLessEqual(len(result["output"].encode("utf-8")),remote_process.MAX_OUTPUT)

    def test_timeout(self):
        self.grant(int(time.time())+60)
        result=remote_process.run([sys.executable,"-c","import time;time.sleep(4)"],timeout_seconds=1)
        self.assertIn("error",result)
        self.assertIn("limite",result["error"])


if __name__=="__main__":
    unittest.main()
