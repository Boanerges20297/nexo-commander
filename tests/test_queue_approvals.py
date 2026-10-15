"""Queue-level authorization regression checks."""
from pathlib import Path
import sys
import tempfile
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
    def test_run_denied_without_approval(self):
        result = file_jobs.queue_and_wait("run_process", "", self.device,
                                          argv=["uname", "-a"], workdir="",
                                          timeout_seconds=2, task_id="test")
        self.assertIn("error", result)
        self.assertEqual(file_jobs.claim(self.device, self.secret), {})

if __name__ == "__main__":
    unittest.main()
