"""Queue-level authorization regression checks."""
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gateway"))
import device_registry
import file_jobs

class QueueApprovalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.original = device_registry.DB
        device_registry.DB = Path(self.tmp.name) / "test.sqlite3"
        self.device = str(uuid.uuid4())
        self.secret = "a" * 64
        assert device_registry.enroll_once(self.device, "VPS", "Linux", self.secret)
        assert device_registry.heartbeat(self.device, self.secret, "linux-0.4.1")
    def tearDown(self):
        device_registry.DB = self.original
        self.tmp.cleanup()
    def test_write_denied_without_approval(self):
        result = file_jobs.queue_and_wait("write_text", "hello.txt", self.device,
                                          content="hello", expected_sha256="NEW")
        self.assertIn("error", result)
        self.assertEqual(file_jobs.claim(self.device, self.secret), {})
    def test_approved_job_does_not_leak_token_to_agent(self):
        from task_approvals import issue
        with file_jobs.db_open() as db:
            token = issue(db, owner_verified=True, device_id=self.device,
                          task_id="unit-task", operations=["write_text"])
        result = []
        worker = threading.Thread(target=lambda: result.append(
            file_jobs.queue_and_wait("write_text", "workspace/ok.txt", self.device,
                                     content="safe", expected_sha256="NEW",
                                     approval_token=token, task_id="unit-task")))
        worker.start()
        job = {}
        for _ in range(100):
            job = file_jobs.claim(self.device, self.secret) or {}
            if job:
                break
            time.sleep(0.02)
        self.assertTrue(job, "No queued job found")
        self.assertNotIn(token, repr(job))
        self.assertNotIn("approval_token", repr(job))
        self.assertNotIn("task_id", repr(job))
        self.assertTrue(file_jobs.complete(self.device, self.secret,
                                           job["job_id"], {"ok": True}))
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result[0]["ok"], True)

    def test_owner_console_grant_works_with_existing_tool_schema(self):
        from task_approvals import issue
        with file_jobs.db_open() as db:
            issue(db, owner_verified=True, device_id=self.device,
                  task_id="console-grant", operations=["write_text"])
        results = []
        worker = threading.Thread(target=lambda: results.append(
            file_jobs.queue_and_wait("write_text", "workspace/ok.txt", self.device,
                                     content="safe", expected_sha256="NEW")))
        worker.start()
        job = {}
        for _ in range(100):
            job = file_jobs.claim(self.device, self.secret) or {}
            if job:
                break
            time.sleep(0.02)
        self.assertTrue(job)
        self.assertEqual(job["operation"], "write_text")
        self.assertNotIn("approval_token", repr(job))
        self.assertTrue(file_jobs.complete(self.device, self.secret,
                                           job["job_id"], {"ok": True}))
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertTrue(results[0]["ok"])

    def test_run_denied_without_approval(self):
        result = file_jobs.queue_and_wait("run_process", "", self.device,
                                          argv=["uname", "-a"], workdir="",
                                          timeout_seconds=2, task_id="test")
        self.assertIn("error", result)
        self.assertEqual(file_jobs.claim(self.device, self.secret), {})

if __name__ == "__main__":
    unittest.main()
