"""NEXO 0.6: exact-command browser approval never implies broad process access."""
import asyncio
from pathlib import Path
import sys
import tempfile
import time
import unittest
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))
import device_registry
import file_jobs
import command_requests as commands
import approval_portal as portal
from task_approvals import active_task


class CommandRequestTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.original=device_registry.DB
        device_registry.DB=Path(self.temp.name)/"dev.sqlite3"
        self.id=str(uuid.uuid4())
        self.key="3"*64
        self.assertTrue(device_registry.enroll_once(self.id,"bta","linux",self.key))
        self.assertTrue(device_registry.heartbeat(self.id,self.key,"linux-0.4.1"))

    def tearDown(self):
        device_registry.DB=self.original
        self.temp.cleanup()

    def create(self, argv=None):
        return commands.request_command(device_id=self.id,task_id="check-linux",
            description="Read Linux version",argv=argv or ["uname","-a"],
            timeout_seconds=3)

    def test_pending_never_dispatches_without_owner(self):
        req=self.create()
        self.assertEqual(req["status"],"pending")
        self.assertEqual(file_jobs.claim(self.id,self.key),{})
        with file_jobs.db_open() as db:
            self.assertIsNone(active_task(db,device_id=self.id,operation="run_process"))
            status=commands.result(db,req["request_id"])
        self.assertEqual(status["status"],"pending owner approval")

    def test_unsafe_arguments_are_rejected(self):
        for bad in (["sh","-c","id"],["python3","-c","print(1)"],
                    ["docker","stop","critical"],["git","branch","-D","main"],
                    ["rm","-rf","/"],["powershell","-Command","Get-Process"]):
            self.assertIn("error",self.create(bad),bad)
        self.assertIn("error",commands.request_command(
            device_id=self.id,task_id="bad/number",description="bad",
            argv=["uname","-a"]))
        self.assertIn("error",commands.request_command(
            device_id=self.id,task_id="normal-name",description="cwd",
            argv=["uname","-a"],workdir="../etc"))

    def test_owner_approval_queues_exactly_one_job(self):
        req=self.create()
        rid=req["request_id"]
        with file_jobs.db_open() as db:
            self.assertTrue(commands.owner_action(db,action="approve",request_id=rid))
            self.assertFalse(commands.owner_action(db,action="approve",request_id=rid))
            self.assertIsNone(active_task(db,device_id=self.id,operation="run_process"))
            self.assertEqual(commands.result(db,rid)["status"],"queued")
        task=file_jobs.claim(self.id,self.key)
        self.assertEqual(task["operation"],"run_process")
        self.assertEqual(task["argv"],["uname","-a"])
        self.assertEqual(task["timeout_seconds"],3)
        self.assertNotIn("approval_token",task)
        self.assertEqual(file_jobs.claim(self.id,self.key),{})
        self.assertTrue(file_jobs.complete(self.id,self.key,task["job_id"],
                              {"exit_code":0,"stdout":"Linux test","stderr":""}))
        with file_jobs.db_open() as db:
            returned=commands.result(db,rid)
            self.assertEqual(returned["status"],"done")
            self.assertEqual(returned["result"]["stdout"],"Linux test")
            self.assertFalse(commands.owner_action(db,action="revoke",request_id=rid))

    def test_owner_portal_action_dispatches_the_one_command(self):
        req=self.create(["python3","--version"])
        with file_jobs.db_open() as db:
            self.assertTrue(portal.apply_action(db,action="approve",request_id=req["request_id"]))
            self.assertFalse(portal.apply_action(db,action="approve",request_id=req["request_id"]))
        task=file_jobs.claim(self.id,self.key)
        self.assertEqual(task["argv"],["python3","--version"])
        self.assertEqual(file_jobs.claim(self.id,self.key),{})

    def test_platform_validation_and_default_host_workdir(self):
        from unittest.mock import patch
        inventory=[{"id":self.id,"platform":"Windows","status":"online",
                    "agent_version":"0.4.1"}]
        with patch.object(commands,"list_devices",return_value=inventory):
            self.assertIn("error",self.create(
                ["systemctl","is-active","nexo-linux-agent.service"]))
        result=commands.request_command(device_id=self.id,task_id="bad-host-cwd",
             description="scope",argv=["systemctl","is-active","nexo-linux-agent.service"],
             workdir="workspace")
        self.assertIn("error",result)

    def test_owner_rechecks_device_platform_at_approval(self):
        req=commands.request_command(device_id=self.id,task_id="platform-change",
             description="show service",argv=[
                "systemctl","is-active","nexo-linux-agent.service"])
        self.assertEqual(req["status"],"pending")
        with file_jobs.db_open() as db:
            db.execute("UPDATE devices SET platform='Windows' WHERE device_id=?",
                       (self.id,))
            self.assertFalse(commands.owner_action(
                db,action="approve",request_id=req["request_id"]))
            self.assertEqual(commands.result(db,req["request_id"])["status"],
                             "pending owner approval")
        self.assertEqual(file_jobs.claim(self.id,self.key),{})

    def test_rejection_does_not_create_job(self):
        req=self.create()
        with file_jobs.db_open() as db:
            self.assertTrue(commands.owner_action(db,action="reject",request_id=req["request_id"]))
            self.assertFalse(commands.owner_action(db,action="approve",request_id=req["request_id"]))
            self.assertEqual(commands.result(db,req["request_id"])["status"],"rejected")
        self.assertEqual(file_jobs.claim(self.id,self.key),{})

    def test_cancel_only_before_agent_claims(self):
        req=self.create()
        with file_jobs.db_open() as db:
            self.assertTrue(commands.owner_action(db,action="approve",request_id=req["request_id"]))
            self.assertTrue(commands.owner_action(db,action="revoke",request_id=req["request_id"]))
            self.assertEqual(commands.result(db,req["request_id"])["status"],"revoked")
        self.assertEqual(file_jobs.claim(self.id,self.key),{})

    def test_claimed_job_cannot_be_falsely_marked_revoked(self):
        req=self.create()
        with file_jobs.db_open() as db:
            self.assertTrue(commands.owner_action(db,action="approve",request_id=req["request_id"]))
        self.assertTrue(file_jobs.claim(self.id,self.key))
        with file_jobs.db_open() as db:
            self.assertFalse(commands.owner_action(db,action="revoke",request_id=req["request_id"]))
            self.assertEqual(commands.result(db,req["request_id"])["status"],"claimed")

    def test_expired_request_never_runs(self):
        req=self.create()
        with file_jobs.db_open() as db:
            db.execute("UPDATE nexo_command_requests SET expires=? WHERE request_id=?",
                       (int(time.time())-1,req["request_id"]))
            self.assertFalse(commands.owner_action(db,action="approve",request_id=req["request_id"]))
        self.assertEqual(file_jobs.claim(self.id,self.key),{})

    def test_exact_argv_is_shown_and_description_escaped(self):
        req=commands.request_command(device_id=self.id,task_id="xss-test",
             description="<script>alert(1)</script>",argv=["uname","-s"])
        with file_jobs.db_open() as db:
            html=portal.owner_dashboard(db,"testCSRF")
            self.assertIn("&lt;script&gt;",html)
            self.assertIn("&quot;uname&quot;",html)
            self.assertIn("&quot;-s&quot;",html)
            self.assertIn("Executar este comando (uma vez)",html)

    def test_generic_web_approval_cannot_grant_reusable_process_access(self):
        rejected=portal.queue_request(device_id=self.id,task_id="no-broad-shell",
                 description="no",operations=["run_process"],valid_minutes=15)
        self.assertIn("error",rejected)


if __name__=="__main__":
    unittest.main()
