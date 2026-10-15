"""File-job queue regression: authenticated owner-only flow and closed SQLite handles."""
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import uuid

HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/"gateway"))
import device_registry
import file_jobs


class FileJobSafety(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.original=device_registry.DB
        device_registry.DB=Path(self.tmp.name)/"devices.sqlite3"
        self.device=str(uuid.uuid4())
        self.secret="f"*64
        self.assertTrue(device_registry.enroll_once(self.device,"Notebook","Windows",self.secret))
        self.assertTrue(device_registry.heartbeat(self.device,self.secret,"0.3.0"))

    def tearDown(self):
        device_registry.DB=self.original
        # Windows raises WinError 32 here if a SQLite connection was not closed.
        self.tmp.cleanup()

    def test_invalid_write_digest_rejected(self):
        self.assertIn("error", file_jobs.queue_and_wait(
            "write_text","src/app.py",self.device,content="hi",expected_sha256="garbage"
        ))
        self.assertIn("error", file_jobs.queue_and_wait(
            "exec","src/app.py",self.device
        ))
        self.assertIsNone(file_jobs.claim(self.device,"0"*64))

    def test_authenticated_round_trip(self):
        outcomes=[]
        th=threading.Thread(target=lambda:outcomes.append(
            file_jobs.queue_and_wait("list_dir","",self.device)
        ))
        th.start()
        task=None
        until=time.monotonic()+5
        while time.monotonic()<until:
            task=file_jobs.claim(self.device,self.secret)
            if task:
                break
            time.sleep(.05)
        self.assertIsNotNone(task)
        self.assertEqual(task["operation"],"list_dir")
        self.assertFalse(file_jobs.complete(self.device,"0"*64,task["job_id"],{"items":[]}))
        self.assertTrue(file_jobs.complete(self.device,self.secret,task["job_id"],{
            "root":"Desktop/Projetos","items":[{"name":"app","type":"dir"}]
        }))
        th.join(timeout=5)
        self.assertFalse(th.is_alive())
        self.assertEqual(outcomes[0]["items"][0]["name"],"app")


if __name__=="__main__":
    unittest.main()
