"""Tests for the foreground NEXO Remote terminal queue."""
from contextlib import closing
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
        with closing(device_registry.connection()) as db:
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
        with closing(device_registry.connection()) as db:
            events=terminal_audit.recent(db,limit=10)
        self.assertTrue(any(e["event"]=="approval_consumed" for e in events))
        delivered = [e for e in events if e["event"] == "input_delivered"]
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0]["command_sha256"],
                         terminal_policy.classify(command)["command_sha256"])
        self.assertNotIn("git push", delivered[0]["command"])
        with closing(device_registry.connection()) as db:
            self.assertTrue(terminal_audit.verify(db)["ok"])

    def test_partial_stdin_write_is_audited_as_rejected_without_content(self):
        session = str(uuid.uuid4())
        command = "echo private-session-marker\\n"
        seen = []
        def worker():
            deadline = time.time() + 3
            while time.time() < deadline:
                job = terminal_jobs.claim(self.device, self.secret, self.instance)
                if job:
                    seen.append(job)
                    terminal_jobs.complete(
                        self.device, self.secret, self.instance, job["job_id"],
                        {"session_id": session, "accepted_bytes": 0})
                    return
                time.sleep(.02)
            self.fail("worker did not receive input")
        thread = threading.Thread(target=worker)
        thread.start()
        result = terminal_jobs.queue_and_wait(
            "input", self.device, session_id=session, data=command)
        thread.join(timeout=4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["accepted_bytes"], 0)
        self.assertEqual(seen[0]["action"], "input")
        with closing(device_registry.connection()) as db:
            events = terminal_audit.recent(db, limit=10)
            self.assertTrue(terminal_audit.verify(db)["ok"])
        rejected = [e for e in events if e["event"] == "input_rejected"]
        self.assertEqual(len(rejected), 1)
        self.assertNotIn("private-session-marker", str(rejected))


    def test_one_owner_approval_renews_only_one_session_batch(self):
        delivered = []

        def run_remote(reply):
            def worker():
                deadline = time.time() + 3
                while time.time() < deadline:
                    job = terminal_jobs.claim(self.device, self.secret, self.instance)
                    if job:
                        delivered.append(job)
                        terminal_jobs.complete(
                            self.device, self.secret, self.instance, job["job_id"], reply)
                        return
                    time.sleep(.02)
                self.fail("agent never received start request")

            thread = threading.Thread(target=worker)
            thread.start()
            result = terminal_jobs.queue_and_wait("start", self.device)
            thread.join(timeout=4)
            self.assertFalse(thread.is_alive())
            return result

        exhausted = {
            "error": "Limite de sessões atingido",
            "status": "capacity_exhausted",
            "generation": 0,
            "active_sessions": 4,
            "session_limit": 4,
        }
        first = run_remote(exhausted)
        self.assertEqual(first["status"], "approval_required", first)
        self.assertEqual(first["active_sessions"], 4)
        self.assertNotIn("capacity_renewal_generation", delivered[-1])
        # Retrying a full quota returns the same pending owner request.
        second = run_remote(exhausted)
        self.assertEqual(second["request_id"], first["request_id"])
        self.assertNotIn("capacity_renewal_generation", delivered[-1])

        task = terminal_jobs._capacity_task(self.device, self.instance, 0)
        with closing(device_registry.connection()) as db:
            db.execute("BEGIN IMMEDIATE")
            task_approvals.issue(
                db, owner_verified=True, device_id=self.device, task_id=task,
                operations=["terminal_capacity"], ttl_seconds=300)
            db.execute("COMMIT")

        created = str(uuid.uuid4())
        renewed = run_remote({
            "session_id": created, "running": True, "capacity_renewed": True,
            "generation": 1, "session_limit": 8,
        })
        self.assertTrue(renewed["running"], renewed)
        self.assertEqual(delivered[-1]["capacity_renewal_generation"], 0)
        with closing(device_registry.connection()) as db:
            self.assertFalse(task_approvals.exact_task_approved(
                db, device_id=self.device, task_id=task,
                operation="terminal_capacity"))
            self.assertTrue(terminal_audit.verify(db)["ok"])
            self.assertTrue(any(
                event["event"] == "approval_consumed"
                for event in terminal_audit.recent(db, limit=10)))

        # Exhausting the newly approved batch requires another owner request.
        next_generation = dict(exhausted, generation=1,
                               active_sessions=8, session_limit=8)
        fresh = run_remote(next_generation)
        self.assertEqual(fresh["status"], "approval_required")
        self.assertNotEqual(fresh["request_id"], first["request_id"])
        self.assertNotIn("capacity_renewal_generation", delivered[-1])

    def test_disabled_fails_closed(self):
        terminal_jobs.ENABLED=False
        result=terminal_jobs.queue_and_wait("start",self.device)
        self.assertIn("desativado",result["error"])


if __name__=="__main__":
    unittest.main()
