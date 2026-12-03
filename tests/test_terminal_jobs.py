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
                    self.assertTrue(job.get("_preserve_session"))
                    self.assertTrue(job.get("_recover_result"))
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
        task=terminal_policy.approval_task_id(self.device,self.instance,session,
            terminal_policy.classify(command)["command_sha256"])
        with closing(device_registry.connection()) as db:
            db.execute("BEGIN IMMEDIATE")
            task_approvals.issue(db,owner_verified=True,device_id=self.device,
                task_id=task,operations=["terminal_critical"],ttl_seconds=300)
            db.execute("COMMIT")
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


    def test_result_receipt_lifecycle(self):
        # Exercise only the existing queue contract in the disposable test DB.
        from unittest.mock import patch
        output=[]
        errors=[]
        sid=str(uuid.uuid4())
        def waiter():
            try:
                output.append(terminal_jobs.queue_and_wait(
                    "read", self.device, session_id=sid))
            except Exception as exc:
                errors.append(exc)
        with patch.object(terminal_jobs,"WAIT_SECONDS",1):
            thread=threading.Thread(target=waiter)
            thread.start()
            job=None
            try:
                end=time.monotonic()+.8
                while time.monotonic()<end:
                    job=terminal_jobs.claim(self.device,self.secret,self.instance)
                    if job:
                        break
                    time.sleep(.01)
                self.assertTrue(job)
            finally:
                thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors,[])
        self.assertEqual(output[0]["status"],"pending_result")
        jid=output[0]["job_id"]
        self.assertEqual(jid,job["job_id"])
        self.assertEqual(terminal_jobs.claim(self.device,self.secret,self.instance),{})
        payload={"session_id":sid,"output":"QA fixture"}
        self.assertTrue(terminal_jobs.complete(self.device,self.secret,self.instance,jid,payload))
        self.assertTrue(terminal_jobs.complete(self.device,self.secret,self.instance,jid,dict(payload)))
        self.assertFalse(terminal_jobs.complete(self.device,self.secret,self.instance,jid,
                        {"session_id":sid,"output":"different fixture"}))
        response=terminal_jobs.get_terminal_result(self.device,jid)
        self.assertEqual(response["status"],"completed")
        self.assertEqual(response["result"],payload)
        self.assertEqual(terminal_jobs.get_terminal_result(str(uuid.uuid4()),jid)["status"],"unavailable")
        with closing(device_registry.connection()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM nexo_terminal_recovery WHERE job_id=?",
                                        (jid,)).fetchone()[0],1)
            db.execute("UPDATE nexo_terminal_recovery SET expires_at=0 WHERE job_id=?",(jid,))
        self.assertEqual(terminal_jobs.get_terminal_result(self.device,jid)["status"],"unavailable")
        with closing(device_registry.connection()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM nexo_terminal_jobs WHERE job_id=?",
                                        (jid,)).fetchone()[0],0)
    def test_recovery_rejects_revoked_and_privileged_devices(self):
        # Seed a receipt directly to exercise the authorization boundary.
        import json
        jid=str(uuid.uuid4())
        now=int(time.time())
        with closing(device_registry.connection()) as db:
            terminal_jobs.init(db)
            db.execute("""INSERT INTO nexo_terminal_jobs
                (job_id,device_id,instance_id,action,payload,state,created,result,completed)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (jid,self.device,self.instance,"read","{}","done",now,
                 json.dumps({"output":"QA fixture"}),now))
            db.execute("""INSERT INTO nexo_terminal_recovery
                (job_id,device_id,instance_id,expires_at) VALUES(?,?,?,?)""",
                (jid,self.device,self.instance,now+300))
        self.assertEqual(terminal_jobs.get_terminal_result(self.device,jid)["status"],"completed")
        from unittest.mock import patch
        with patch("root_sessions.enabled_device",return_value=True):
            self.assertEqual(terminal_jobs.get_terminal_result(self.device,jid)["status"],"unavailable")
        with closing(device_registry.connection()) as db:
            db.execute("UPDATE devices SET revoked=1 WHERE device_id=?",(self.device,))
        self.assertEqual(terminal_jobs.get_terminal_result(self.device,jid)["status"],"unavailable")
        with closing(device_registry.connection()) as db:
            self.assertIsNone(db.execute("SELECT result FROM nexo_terminal_jobs WHERE job_id=?",(jid,)).fetchone())
            self.assertIsNone(db.execute("SELECT result_digest FROM nexo_terminal_recovery WHERE job_id=?",(jid,)).fetchone())
        self.assertIn("error",terminal_jobs.queue_and_wait("start",self.device))
    def test_unclaimed_job_reports_non_delivery(self):
        from unittest.mock import patch
        with patch.object(terminal_jobs,"WAIT_SECONDS",0):
            result=terminal_jobs.queue_and_wait("read",self.device,session_id=str(uuid.uuid4()))
        self.assertEqual(result["status"],"not_delivered")
        self.assertEqual(self.claim_if_available(),{})
        self.assertEqual(terminal_jobs.get_terminal_result(self.device,result["job_id"])["status"],"not_delivered")
    def claim_if_available(self):
        return terminal_jobs.claim(self.device,self.secret,self.instance)
    def test_real_http_lost_confirmation_recovers_without_reexecution(self):
        import json
        import logging
        import socket
        import urllib.parse
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from unittest.mock import Mock, patch
        sys.path.insert(0,str(ROOT/"scripts"))
        import nexo_remote_agent as agent
        case=self
        sid=str(uuid.uuid4())
        stop=threading.Event()
        release=threading.Event()
        confirmed=threading.Event()
        deliveries=[]
        executions=[]
        manager=Mock()
        def handle(job):
            executions.append(job["job_id"])
            return {"session_id":sid,"output":"QA recovered output"}
        manager.handle.side_effect=handle
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def reply(self,value):
                raw=json.dumps(value).encode()
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            def do_GET(self):
                query=urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                if (self.headers.get("Authorization")!="Bearer "+case.secret or
                    query.get("device_id")!=[case.device] or
                    query.get("instance_id")!=[case.instance]):
                    self.send_error(401)
                    return
                self.reply({"job":case.claim_if_available() or None})
            def do_POST(self):
                if self.headers.get("Authorization")!="Bearer "+case.secret:
                    self.send_error(401)
                    return
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path=="/v1/remote/heartbeat":
                    ok=terminal_jobs.heartbeat(body["device_id"],case.secret,
                        instance_id=body["instance_id"],launcher_user="tester",
                        platform="QA",shell="fixture",pid=1234)
                    self.reply({"ok":ok})
                elif self.path=="/v1/remote/result":
                    deliveries.append(body)
                    if not release.wait(5):
                        self.send_error(503)
                        return
                    accepted=terminal_jobs.complete(body["device_id"],case.secret,
                        body["instance_id"],body["job_id"],body["result"])
                    if len(deliveries)==1:
                        self.close_connection=True
                        self.connection.shutdown(socket.SHUT_RDWR)
                        self.connection.close()
                    else:
                        self.reply({"accepted":accepted})
                        if accepted:
                            confirmed.set()
                            stop.set()
                else:
                    self.send_error(404)
        identity={"device_id":self.device,"instance_id":self.instance,
                  "launcher_user":"tester","platform":"QA","shell":"fixture","pid":1234}
        with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server, patch.object(agent,"HEARTBEAT_SECONDS",.05), patch.object(agent,"POLL_SECONDS",.01), patch.object(agent,"RETRY_SECONDS",.05), patch.object(terminal_jobs,"WAIT_SECONDS",.8):
            listener=threading.Thread(target=server.serve_forever,daemon=True)
            listener.start()
            runner=threading.Thread(target=agent.run_agent_loop,args=(
                "http://127.0.0.1:"+str(server.server_port),self.secret,identity,
                Path(self.tmp.name)/"fixture.log",manager,logging.getLogger("qa-http")),
                kwargs={"stop":stop})
            runner.start()
            try:
                waiting=terminal_jobs.queue_and_wait("read",self.device,session_id=sid)
                self.assertEqual(waiting["status"],"pending_result",waiting)
                release.set()
                self.assertTrue(confirmed.wait(5))
                recovered=terminal_jobs.get_terminal_result(self.device,waiting["job_id"])
                self.assertEqual(recovered["status"],"completed")
                self.assertEqual(recovered["result"]["output"],"QA recovered output")
                self.assertEqual(executions,[waiting["job_id"]])
                self.assertEqual(len(deliveries),2)
                self.assertEqual(deliveries[0],deliveries[1])
                self.assertEqual(self.claim_if_available(),{})
            finally:
                release.set()
                stop.set()
                runner.join(5)
                server.shutdown()
                listener.join(3)
            self.assertFalse(runner.is_alive())
    def test_completed_input_erases_raw_payload_and_duplicate_is_idempotent(self):
        from unittest.mock import patch
        sid=str(uuid.uuid4())
        command="echo qa-fixture"
        task=terminal_policy.approval_task_id(self.device,self.instance,sid,
            terminal_policy.classify(command)["command_sha256"])
        with closing(device_registry.connection()) as db:
            db.execute("BEGIN IMMEDIATE")
            task_approvals.issue(db,owner_verified=True,device_id=self.device,
                task_id=task,operations=["terminal_critical"],ttl_seconds=300)
            db.execute("COMMIT")
        outcome=[]
        thread=threading.Thread(target=lambda:outcome.append(
            terminal_jobs.queue_and_wait("input",self.device,session_id=sid,data=command)))
        with patch.object(terminal_jobs,"WAIT_SECONDS",1):
            thread.start()
            job=None
            try:
                end=time.monotonic()+.8
                while time.monotonic()<end:
                    job=self.claim_if_available()
                    if job:
                        break
                    time.sleep(.01)
                self.assertTrue(job)
            finally:
                thread.join(3)
        self.assertEqual(outcome[0]["status"],"pending_result")
        jid=job["job_id"]
        result={"session_id":sid,"accepted_bytes":len(command.encode())}
        self.assertTrue(terminal_jobs.complete(self.device,self.secret,self.instance,jid,result))
        with closing(device_registry.connection()) as db:
            row=db.execute("SELECT payload FROM nexo_terminal_jobs WHERE job_id=?",(jid,)).fetchone()
            self.assertEqual(row[0],"{}")
            stamp=db.execute("SELECT last_input_at FROM nexo_terminal_input_activity WHERE device_id=?",(self.device,)).fetchone()[0]
        self.assertTrue(terminal_jobs.complete(self.device,self.secret,self.instance,jid,result))
        with closing(device_registry.connection()) as db:
            self.assertEqual(db.execute("SELECT last_input_at FROM nexo_terminal_input_activity WHERE device_id=?",(self.device,)).fetchone()[0],stamp)
            self.assertEqual(sum(e["event"]=="input_delivered" for e in terminal_audit.recent(db,limit=10)),1)
            self.assertTrue(terminal_audit.verify(db)["ok"])
        new_instance=str(uuid.uuid4())
        self.assertTrue(terminal_jobs.heartbeat(self.device,self.secret,
            instance_id=new_instance,launcher_user="tester",platform="QA",shell="fixture",pid=1235))
        self.assertEqual(terminal_jobs.get_terminal_result(self.device,jid)["status"],"unavailable")
        self.assertFalse(terminal_jobs.complete(self.device,self.secret,self.instance,jid,result))
        with closing(device_registry.connection()) as db:
            self.assertIsNone(db.execute("SELECT result FROM nexo_terminal_jobs WHERE job_id=?",(jid,)).fetchone())
            self.assertIsNone(db.execute("SELECT result_digest FROM nexo_terminal_recovery WHERE job_id=?",(jid,)).fetchone())
    def test_disabled_fails_closed(self):
        terminal_jobs.ENABLED=False
        result=terminal_jobs.queue_and_wait("start",self.device)
        self.assertIn("desativado",result["error"])


if __name__=="__main__":
    unittest.main()
