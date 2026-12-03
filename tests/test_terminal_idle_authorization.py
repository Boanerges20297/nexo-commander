"""Five-minute idle input authorization, with no real waiting or external services."""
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
class IdleAuthorization(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old_db=device_registry.DB
        self.old_enabled=terminal_jobs.ENABLED
        device_registry.DB=Path(self.tmp.name)/"devices.sqlite3"
        terminal_jobs.ENABLED=True
        self.device=str(uuid.uuid4())
        self.secret="a"*64
        self.instance=str(uuid.uuid4())
        self.sid=str(uuid.uuid4())
        self.assertTrue(device_registry.enroll_once(self.device,"test-host","Windows",self.secret))
        self.heartbeat()
    def tearDown(self):
        terminal_jobs.ENABLED=self.old_enabled
        device_registry.DB=self.old_db
        self.tmp.cleanup()
    def heartbeat(self):
        self.assertTrue(terminal_jobs.heartbeat(self.device,self.secret,instance_id=self.instance,
            launcher_user="tester",platform="Windows",shell="powershell.exe",pid=1234))
    def approve(self, sid, command):
        task=terminal_policy.approval_task_id(self.device,self.instance,sid,
            terminal_policy.classify(command)["command_sha256"])
        with closing(device_registry.connection()) as db:
            db.execute("BEGIN IMMEDIATE")
            task_approvals.issue(db,owner_verified=True,device_id=self.device,
                task_id=task,operations=["terminal_critical"],ttl_seconds=300)
            db.execute("COMMIT")
        return task
    def deliver(self, action, result, **kwargs):
        errors=[]; seen=[]
        def worker():
            try:
                end=time.monotonic()+3
                while time.monotonic()<end:
                    job=terminal_jobs.claim(self.device,self.secret,self.instance)
                    if job:
                        seen.append(job)
                        if not terminal_jobs.complete(self.device,self.secret,
                                self.instance,job["job_id"],result):
                            raise AssertionError("completion rejected")
                        return
                    time.sleep(.02)
                raise AssertionError("job not received")
            except Exception as exc:
                errors.append(exc)
        thread=threading.Thread(target=worker)
        thread.start()
        actual=terminal_jobs.queue_and_wait(action,self.device,**kwargs)
        thread.join(timeout=4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors,[])
        self.assertEqual(len(seen),1)
        self.assertEqual(seen[0]["action"],action)
        return actual
    def activity(self):
        with closing(device_registry.connection()) as db:
            return db.execute("SELECT instance_id,last_input_at FROM nexo_terminal_input_activity WHERE device_id=?",
                (self.device,)).fetchone()
    def input(self, command, sid=None):
        return terminal_jobs.queue_and_wait("input",self.device,session_id=sid or self.sid,data=command)
    def accepted(self, command):
        return self.deliver("input",{"session_id":self.sid,"accepted_bytes":len(command.encode())},
            session_id=self.sid,data=command)
    def test_exact_approval_and_300_second_boundary(self):
        command="echo safe\n"
        blocked=self.input(command)
        self.assertEqual(blocked["status"],"approval_required")
        self.assertEqual(blocked["reason"],"idle_authorization")
        self.assertEqual(blocked["risk"],"normal")
        self.assertIsNone(self.activity())
        task=self.approve(self.sid,command)
        self.assertEqual(self.input("echo different\n")["status"],"approval_required")
        self.assertEqual(self.input(command,str(uuid.uuid4()))["status"],"approval_required")
        self.assertEqual(self.accepted(command)["accepted_bytes"],len(command.encode()))
        instance,stamp=self.activity()
        self.assertEqual(instance,self.instance)
        self.assertEqual(terminal_jobs.agents()["agents"][0]["input_authorization"],"active")
        with closing(device_registry.connection()) as db:
            self.assertFalse(task_approvals.exact_task_approved(db,device_id=self.device,
                task_id=task,operation="terminal_critical"))
            self.assertTrue(terminal_jobs._input_window_active(db,self.device,self.instance,stamp+299))
            self.assertFalse(terminal_jobs._input_window_active(db,self.device,self.instance,stamp+300))
            self.assertFalse(terminal_jobs._input_window_active(db,self.device,self.instance,stamp-1))
            db.execute("UPDATE nexo_terminal_input_activity SET last_input_at=? WHERE device_id=?",
                (int(time.time())-301,self.device))
        expired=self.activity()
        self.heartbeat()
        self.deliver("read",{"session_id":self.sid,"running":True,"output":"still running"},session_id=self.sid)
        other=str(uuid.uuid4())
        self.deliver("start",{"session_id":other,"running":True})
        self.deliver("resize",{"session_id":self.sid,"resized":True},session_id=self.sid,rows=30,cols=120)
        self.assertEqual(self.activity(),expired)
        agent=terminal_jobs.agents()["agents"][0]
        self.assertEqual(agent["status"],"online")
        self.assertEqual(agent["input_authorization"],"locked")
        self.assertEqual(self.input(command,other)["reason"],"idle_authorization")
        self.approve(self.sid,command)
        self.accepted(command)
        self.accepted("echo next\n")
        self.assertEqual(terminal_jobs.agents()["agents"][0]["input_authorization"],"active")
        with closing(device_registry.connection()) as db:
            self.assertTrue(terminal_audit.verify(db)["ok"])
    def test_queued_input_cannot_outlive_original_idle_window(self):
        from unittest.mock import patch
        import json
        command = "echo queued"
        base = int(time.time())
        clock = [base]
        with patch.object(terminal_jobs.time, "time", side_effect=lambda: clock[0]):
            self.heartbeat()
            with closing(device_registry.connection()) as db:
                db.execute("INSERT INTO nexo_terminal_input_activity VALUES(?,?,?)",
                           (self.device,self.instance,base-299))
            results=[]
            worker=threading.Thread(target=lambda: results.append(self.input(command)))
            worker.start()
            try:
                end=time.monotonic()+3
                row=None
                while time.monotonic()<end:
                    with closing(device_registry.connection()) as db:
                        row=db.execute("SELECT job_id,payload FROM nexo_terminal_jobs WHERE state='queued'").fetchone()
                    if row:
                        break
                    time.sleep(.02)
                self.assertIsNotNone(row)
                self.assertEqual(json.loads(row[1])["_input_deadline"],base+1)
                clock[0]=base+1
                self.heartbeat()
                # A later authorization cannot resurrect a queued command
                # whose original deadline was crossed.
                with closing(device_registry.connection()) as db:
                    db.execute("UPDATE nexo_terminal_input_activity SET last_input_at=? WHERE device_id=?",
                               (clock[0],self.device))
                self.assertEqual(terminal_jobs.claim(self.device,self.secret,self.instance),{})
            finally:
                worker.join(timeout=10)
            self.assertFalse(worker.is_alive())
            self.assertEqual(len(results),1)
            self.assertEqual(results[0]["status"],"authorization_expired")
            self.assertIn("nao foi enviado",results[0]["note"])
            with closing(device_registry.connection()) as db:
                self.assertTrue(terminal_audit.verify(db)["ok"])
                events=terminal_audit.recent(db,limit=10)
                self.assertTrue(any(e["event"]=="blocked" for e in events))
                self.assertFalse(any(e["event"]=="input_delivered" for e in events))
    def test_partial_and_mismatched_session_do_not_activate_window(self):
        command="echo partial\n"
        for result in ({"session_id":self.sid,"accepted_bytes":2,"error":"partial"},
                       {"session_id":str(uuid.uuid4()),"accepted_bytes":len(command.encode())}):
            self.approve(self.sid,command)
            self.deliver("input",result,session_id=self.sid,data=command)
            self.assertIsNone(self.activity())
            self.assertEqual(self.input(command)["reason"],"idle_authorization")
    def test_restarted_instance_does_not_inherit_window(self):
        command="echo first\n"
        self.approve(self.sid,command)
        self.accepted(command)
        self.instance=str(uuid.uuid4())
        self.heartbeat()
        self.assertEqual(terminal_jobs.agents()["agents"][0]["input_authorization"],"locked")
        self.assertEqual(self.input(command)["reason"],"idle_authorization")
    def test_critical_still_requires_approval_in_active_window(self):
        command="echo first\n"
        self.approve(self.sid,command)
        self.accepted(command)
        result=self.input("git push origin main\n")
        self.assertEqual(result["status"],"approval_required")
        self.assertEqual(result["reason"],"command_risk")
        self.assertEqual(result["risk"],"critical")
if __name__=="__main__":
    unittest.main()
