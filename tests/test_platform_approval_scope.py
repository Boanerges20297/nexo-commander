"""Owner-web approval is Linux only. Windows scoped file edits are direct."""
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))
import device_registry
import file_jobs
import approval_portal


class PlatformApprovalScope(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old=device_registry.DB
        device_registry.DB=Path(self.tmp.name)/"devices.sqlite3"
        self.windows=str(uuid.uuid4())
        self.linux=str(uuid.uuid4())
        self.win_secret="9"*64
        self.linux_secret="8"*64
        self.assertTrue(device_registry.enroll_once(
            self.windows,"STI01","Windows",self.win_secret))
        self.assertTrue(device_registry.heartbeat(
            self.windows,self.win_secret,"0.4.1"))
        # enroll_once intentionally allows only the FIRST device.
        # Simulate the already owner-enrolled second device in the same DB.
        with file_jobs.db_open() as db:
            from device_registry import token_hash
            db.execute("""INSERT INTO devices
                (device_id,hostname,platform,secret_hash,enrolled_at)
                VALUES (?,?,?,?,?)""",
                (self.linux,"bta","linux",token_hash(self.linux_secret),
                 int(time.time())))
        self.assertTrue(device_registry.heartbeat(
            self.linux,self.linux_secret,"linux-0.4.1"))

    def tearDown(self):
        device_registry.DB=self.old
        self.tmp.cleanup()

    def round_trip(self,device,secret,operation,**kwargs):
        output=[]
        worker=threading.Thread(target=lambda:output.append(
            file_jobs.queue_and_wait(operation,"app/example.py",device,**kwargs)))
        worker.start()
        job={}
        for _ in range(150):
            job=file_jobs.claim(device,secret) or {}
            if job: break
            time.sleep(.02)
        self.assertTrue(job,"No queue item created")
        self.assertEqual(job["operation"],operation)
        self.assertNotIn("approval_token",job)
        self.assertNotIn("task_id",job)
        self.assertTrue(file_jobs.complete(device,secret,job["job_id"],
                                           {"ok":True,"sha256":"a"*64}))
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertTrue(output[0].get("ok"),output)
        return job

    def test_windows_write_without_owner_web_grant(self):
        self.round_trip(self.windows,self.win_secret,"write_text",
            content="hello",expected_sha256="NEW")

    def test_windows_patch_without_owner_web_grant(self):
        self.round_trip(self.windows,self.win_secret,"patch_text",
            find="old",replace="new",expected_sha256="c"*64)

    def test_linux_write_still_requires_owner_web_grant(self):
        result=file_jobs.queue_and_wait("write_text","app/test.py",self.linux,
                                        content="test",expected_sha256="NEW")
        self.assertIn("error",result)
        self.assertEqual(file_jobs.claim(self.linux,self.linux_secret),{})

    def test_linux_patch_still_requires_owner_web_grant(self):
        result=file_jobs.queue_and_wait("patch_text","app/test.py",self.linux,
                                        find="a",replace="b",expected_sha256="a"*64)
        self.assertIn("error",result)
        self.assertEqual(file_jobs.claim(self.linux,self.linux_secret),{})

    def test_linux_approved_write_succeeds(self):
        from task_approvals import issue
        with file_jobs.db_open() as db:
            issue(db,owner_verified=True,device_id=self.linux,
                  task_id="authorized-linux-edit",operations=["write_text"])
        self.round_trip(self.linux,self.linux_secret,"write_text",
                        content="safe",expected_sha256="NEW")

    def test_portal_does_not_offer_windows_approval(self):
        result=approval_portal.queue_request(
            device_id=self.windows,task_id="win-no-panel",
            description="Windows file edit",operations=["write_text"])
        self.assertIn("error",result)
        with file_jobs.db_open() as db:
            approval_portal.init(db)
            self.assertEqual(db.execute(
                "SELECT count(*) FROM nexo_portal_requests").fetchone()[0],0)

    def test_capacity_renewal_is_owner_approved_even_on_windows(self):
        first = approval_portal.queue_request(
            device_id=self.windows, task_id="session-batch-00001",
            description="Renew four NEXO terminals without closing work",
            operations=["terminal_capacity"], valid_minutes=5)
        self.assertEqual(first.get("status"), "pending", first)
        second = approval_portal.queue_request(
            device_id=self.windows, task_id="session-batch-00001",
            description="Same renewal request", operations=["terminal_capacity"],
            valid_minutes=5)
        self.assertEqual(second["request_id"], first["request_id"])
        with file_jobs.db_open() as db:
            self.assertEqual(db.execute(
                "SELECT count(*) FROM nexo_portal_requests "
                "WHERE task_id='session-batch-00001'").fetchone()[0], 1)

    def test_portal_still_offers_linux_approval(self):
        result=approval_portal.queue_request(
            device_id=self.linux,task_id="linux-still-secured",
            description="Linux edit",operations=["write_text"])
        self.assertEqual(result.get("status"),"pending")

    def test_windows_digest_validation_survives(self):
        self.assertIn("error",file_jobs.queue_and_wait(
            "write_text","../outside.py",self.windows,
            content="bad",expected_sha256="BAD"))
        self.assertIn("error",file_jobs.queue_and_wait(
            "patch_text","test.py",self.windows,
            find="a",replace="b",expected_sha256="bad"))
        self.assertEqual(file_jobs.claim(self.windows,self.win_secret),{})


if __name__=="__main__":
    unittest.main()
