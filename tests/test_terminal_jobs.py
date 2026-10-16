"""Tests for the foreground NEXO Remote terminal queue."""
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
import terminal_jobs
import terminal_policy
import terminal_audit
import task_approvals


class TerminalQueue(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old_db=device_registry.DB
        self.old_enabled=terminal_jobs.ENABLED
        device_registry.DB=Path(self.tmp.name)/"devices.sqlite3"
        terminal_jobs.ENABLED=True
        self.device=str(uuid.uuid4())
        self.secret="a"*64
        self.instance=str(uuid.uuid4())
        self.assertTrue(device_registry.enroll_once(
            self.device,"test-host","Linux",self.secret))
        self.assertTrue(terminal_jobs.heartbeat(
            self.device,self.secret,instance_id=self.instance,
            launcher_user="tester",platform="Linux",shell="/bin/sh",pid=1234))

    def tearDown(self):
        terminal_jobs.ENABLED=self.old_enabled
        device_registry.DB=self.old_db
        self.tmp.cleanup()

    def test_status_reports_foreground_identity(self):
        status=terminal_jobs.agents()
        self.assertTrue(status["enabled"])
        self.assertEqual(len(status["agents"]),1)
        agent=status["agents"][0]
        self.assertEqual(agent["launcher_user"],"tester")
        self.assertEqual(agent["status"],"online")

    def test_job_bound_to_current_foreground_instance(self):
        wrong=str(uuid.uuid4())
        self.assertIsNone(
            terminal_jobs.claim(self.device,self.secret,wrong))

        def worker():
            deadline=time.time()+3
            while time.time()<deadline:
                job=terminal_jobs.claim(
                    self.device,self.secret,self.instance)
                if job:
                    self.assertEqual(job["action"],"start")
                    terminal_jobs.complete(
                        self.device,self.secret,self.instance,job["job_id"],
                        {"session_id":str(uuid.uuid4()),"running":True})
                    return
                time.sleep(0.02)
            self.fail("worker did not receive terminal job")

        thread=threading.Thread(target=worker)
        thread.start()
        result=terminal_jobs.queue_and_wait("start",self.device)
        thread.join(timeout=4)
        self.assertTrue(result.get("running"),result)
        self.assertIn("session_id",result)

    def test_relaunch_expires_old_queued_jobs(self):
        old_instance=self.instance
        new_instance=str(uuid.uuid4())
        self.assertTrue(terminal_jobs.heartbeat(
            self.device,self.secret,instance_id=new_instance,
            launcher_user="tester",platform="Linux",shell="/bin/sh",pid=2222))
        self.assertIsNone(
            terminal_jobs.claim(self.device,self.secret,old_instance))
        status=terminal_jobs.agents()["agents"][0]
        self.assertEqual(status["instance_id"],new_instance)

    def test_critical_input_requires_exact_one_use_owner_approval(self):
        session=str(uuid.uuid4())
        command="git push origin main\n"
        first=terminal_jobs.queue_and_wait(
            "input",self.device,session_id=session,data=command)
        self.assertEqual(first.get("status"),"approval_required",first)
        self.assertEqual(first.get("risk"),"critical")
        with device_registry.connection() as db:
            queued=db.execute(
                "SELECT COUNT(*) FROM nexo_terminal_jobs WHERE state='queued'"
            ).fetchone()[0]
            self.assertEqual(queued,0)
            decision=terminal_policy.classify(command)
            task=terminal_policy.approval_task_id(
                self.device,self.instance,session,decision["command_sha256"])
            db.execute("BEGIN IMMEDIATE")
            task_approvals.issue(
                db,owner_verified=True,device_id=self.device,task_id=task,
                operations=["terminal_critical"],ttl_seconds=300)
            db.execute("COMMIT")

        seen=[]
        def worker():
            deadline=time.time()+3
            while time.time()<deadline:
                job=terminal_jobs.claim(self.device,self.secret,self.instance)
                if job:
                    seen.append(job)
                    terminal_jobs.complete(
                        self.device,self.secret,self.instance,job["job_id"],
                        {"session_id":session,"accepted_bytes":len(command.encode())})
                    return
                time.sleep(.02)
            self.fail("critical command did not reach agent after approval")

        thread=threading.Thread(target=worker)
        thread.start()
        allowed=terminal_jobs.queue_and_wait(
            "input",self.device,session_id=session,data=command)
        thread.join(timeout=4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(seen[0]["action"],"input")
        self.assertEqual(seen[0]["data"],command)
        self.assertEqual(allowed.get("risk"),"critical")

        # The exact grant is consumed/revoked by the successful forwarding.
        again=terminal_jobs.queue_and_wait(
            "input",self.device,session_id=session,data=command)
        self.assertEqual(again.get("status"),"approval_required",again)
        with device_registry.connection() as db:
            events=terminal_audit.recent(db,limit=10)
        self.assertTrue(any(e["event"]=="approval_consumed" for e in events))

    def test_disabled_fails_closed(self):
        terminal_jobs.ENABLED=False
        result=terminal_jobs.queue_and_wait("start",self.device)
        self.assertIn("desativado",result["error"])


if __name__=="__main__":
    unittest.main()
