"""Security regression checks: read-only paths and authenticated job exchange."""
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import uuid

HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/"gateway"))
sys.path.insert(0,str(HERE/"notebook"))
import readonly
import device_registry
import readonly_jobs

class FilesystemSafety(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.original=readonly.ROOT
        self.root=Path(self.temp.name)/"source"
        self.root.mkdir()
        readonly.ROOT=self.root
        (self.root/"hello.md").write_text("conteudo real de teste",encoding="utf-8")
        (self.root/"inside").mkdir()
        (self.root/"inside"/"example.py").write_text("print('hello')",encoding="utf-8")
        (self.root/".env").write_text("DO_NOT_SHARE",encoding="utf-8")
        (self.root/"secret.txt").write_text("DO_NOT_SHARE",encoding="utf-8")
        (self.root/"big.md").write_text("a"*16001,encoding="utf-8")
        (self.root/"binary.exe").write_bytes(b"MZ")

    def tearDown(self):
        readonly.ROOT=self.original
        self.temp.cleanup()

    def test_list_and_read_scoped(self):
        r=readonly.list_dir("")
        self.assertEqual(r["root"],"NEXO/source")
        names={i["name"] for i in r["items"]}
        self.assertIn("inside",names)
        self.assertNotIn(".env",names)
        self.assertNotIn("secret.txt",names)
        self.assertEqual(readonly.read_text("inside/example.py")["content"],"print('hello')")

    def test_traversal_and_absolute_paths_rejected(self):
        for path in ("../outside","/etc/passwd",r"C:\\Users\\Boanerges","inside/../hello.md",".git/config","secret.txt"):
            self.assertIn("error",readonly.read_text(path),path)
        self.assertIn("error",readonly.perform("run_shell","hello.md"))

    def test_text_size_and_extension(self):
        self.assertIn("error",readonly.read_text("big.md"))
        self.assertIn("error",readonly.read_text("binary.exe"))

    def test_symlink_rejected(self):
        outside=Path(self.temp.name)/"outside.txt"
        outside.write_text("protected",encoding="utf-8")
        link=self.root/"escape.md"
        try:
            link.symlink_to(outside)
        except (OSError,NotImplementedError):
            self.skipTest("symlink privileges unavailable")
        self.assertIn("error",readonly.read_text("escape.md"))

class QueueSecurity(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.original=device_registry.DB
        device_registry.DB=Path(self.temp.name)/"devices.sqlite3"
        self.did=str(uuid.uuid4())
        self.secret="a"*64
        self.assertTrue(device_registry.enroll_once(self.did,"TestNote","Windows",self.secret))
        self.assertTrue(device_registry.heartbeat(self.did,self.secret,"0.2.0"))

    def tearDown(self):
        device_registry.DB=self.original
        self.temp.cleanup()

    def test_only_registered_agent_can_claim(self):
        self.assertIsNone(readonly_jobs.claim(self.did,"b"*64))
        self.assertEqual(readonly_jobs.claim(self.did,self.secret),{})

    @unittest.skipUnless(sys.platform=="win32", "Windows-specific SQLite handle check")
    def test_sqlite_connections_released(self):
        # On Windows, this raises WinError 32 if any SQLite connection leaked.
        self.assertIsNone(readonly_jobs.claim(self.did,"b"*64))
        self.assertEqual(readonly_jobs.claim(self.did,self.secret),{})
        dbpath=device_registry.DB
        moved=dbpath.with_suffix(".moved")
        dbpath.rename(moved)
        moved.rename(dbpath)

    def test_job_round_trip(self):
        result=[]
        t=threading.Thread(target=lambda:result.append(readonly_jobs.queue_and_wait("list_dir","",self.did)))
        t.start()
        task={}
        end=time.monotonic()+5
        while time.monotonic()<end:
            task=readonly_jobs.claim(self.did,self.secret)
            if task:
                break
            time.sleep(.05)
        self.assertTrue(task)
        self.assertEqual(task["operation"],"list_dir")
        self.assertFalse(readonly_jobs.complete(self.did,"wrong",task["job_id"],{"items":[]}))
        self.assertTrue(readonly_jobs.complete(self.did,self.secret,task["job_id"],{"items":[{"name":"hello.md"}]}))
        t.join(timeout=5)
        self.assertFalse(t.is_alive())
        self.assertEqual(result[0]["items"][0]["name"],"hello.md")

if __name__=="__main__":
    unittest.main()
