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


    def test_read_text_offset_round_trip(self):
        outcomes=[]
        th=threading.Thread(target=lambda:outcomes.append(
            file_jobs.queue_and_wait("read_text","teste_nexo.txt",self.device,start_line=3)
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
        self.assertEqual(task["operation"],"read_text")
        self.assertEqual(task["path"],"teste_nexo.txt")
        self.assertEqual(task["start_line"],3)
        self.assertTrue(file_jobs.complete(self.device,self.secret,task["job_id"],{
            "content":"terceira linha","start_line":3
        }))
        th.join(timeout=5)
        self.assertFalse(th.is_alive())
        self.assertEqual(outcomes[0]["content"],"terceira linha")

    def test_remote_process_queue_requires_version_and_correct_device(self):
        # Existing v0.3 agents never receive an executable job.
        self.assertIn("error",file_jobs.queue_and_wait(
            "run_process","",self.device,
            argv=["python","-V"],workdir="",timeout_seconds=2
        ))
        self.assertTrue(device_registry.heartbeat(self.device,self.secret,"0.4.0"))
        self.assertIn("error",file_jobs.queue_and_wait(
            "run_process","",self.device,argv="python -V"
        ))
        from task_approvals import issue
        with file_jobs.db_open() as db:
            approval_token = issue(
                db, owner_verified=True, device_id=self.device,
                task_id="unit-process", operations=["run_process"])
        results=[]
        t=threading.Thread(target=lambda:results.append(file_jobs.queue_and_wait(
            "run_process","",self.device,
            argv=["python","-V"],workdir="",timeout_seconds=2,
            task_id="unit-process",approval_token=approval_token
        )))
        t.start()
        task=None
        end=time.monotonic()+5
        while time.monotonic()<end:
            task=file_jobs.claim(self.device,self.secret)
            if task:
                break
            time.sleep(.05)
        self.assertIsNotNone(task)
        self.assertEqual(task["operation"],"run_process")
        self.assertEqual(task["argv"],["python","-V"])
        self.assertFalse(file_jobs.complete(self.device,"0"*64,task["job_id"],{"exit_code":0}))
        self.assertTrue(file_jobs.complete(self.device,self.secret,task["job_id"],{"exit_code":0,"output":"ok"}))
        t.join(timeout=5)
        self.assertFalse(t.is_alive())
        self.assertEqual(results[0]["output"],"ok")


    def test_remote_search_requires_updated_agent(self):
        self.assertIn("error",file_jobs.queue_and_wait(
            "search_files","",self.device,query="report",limit=10
        ))
        self.assertTrue(device_registry.heartbeat(self.device,self.secret,"0.4.1"))
        self.assertIn("error",file_jobs.queue_and_wait(
            "search_files","",self.device,query="../",limit=10
        ))
        output=[]
        thread=threading.Thread(target=lambda:output.append(
            file_jobs.queue_and_wait("search_files","",self.device,query="report",limit=10)))
        thread.start()
        job=None
        until=time.monotonic()+5
        while time.monotonic()<until:
            job=file_jobs.claim(self.device,self.secret)
            if job:
                break
            time.sleep(.05)
        self.assertIsNotNone(job)
        self.assertEqual(job["operation"],"search_files")
        self.assertEqual(job["query"],"report")
        self.assertTrue(file_jobs.complete(self.device,self.secret,job["job_id"],{
            "root":"Desktop/Projetos","items":[{"path":"report/main.py","type":"file"}]
        }))
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(output[0]["items"][0]["path"],"report/main.py")


    def test_gateway_read_file_routes_to_file_jobs(self):
        # Guard against reintroducing the legacy readonly_jobs queue.
        import ast
        tree=ast.parse((HERE/"gateway"/"server.py").read_text(encoding="utf-8"))
        routes=[node for node in tree.body
                if isinstance(node,ast.AsyncFunctionDef) and node.name=="read_file"]
        self.assertEqual(len(routes),1)
        imports=[(node.module,alias.name)
                 for node in ast.walk(routes[0])
                 if isinstance(node,ast.ImportFrom)
                 for alias in node.names if alias.name=="queue_and_wait"]
        self.assertEqual(imports,[("file_jobs","queue_and_wait")])


if __name__=="__main__":
    unittest.main()
