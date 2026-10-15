"""NEXO 0.7: scoped admin manifests are PREVIEW-ONLY."""
import asyncio
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

from starlette.requests import Request

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))

import device_registry
import admin_plans
import command_audit
import file_jobs
import approval_portal


class AdminPlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.original=device_registry.DB
        device_registry.DB=Path(self.tmp.name)/"plans.sqlite3"
        self.device=str(uuid.uuid4())
        self.secret="7"*64
        self.assertTrue(device_registry.enroll_once(self.device,"bta","linux",self.secret))
        self.assertTrue(device_registry.heartbeat(self.device,self.secret,"linux-0.4.1"))

    def tearDown(self):
        device_registry.DB=self.original
        self.tmp.cleanup()

    def plan(self, operation="docker.restart", target="nexo-gateway",
             description="Review NEXO Gateway restart"):
        return admin_plans.request_plan(
            device_id=self.device,task_id="review-nexo-service",operation=operation,
            target=target,description=description)

    def test_plan_is_not_authorization_or_job(self):
        response=self.plan()
        self.assertEqual(response["status"],"preview_only")
        self.assertFalse(response["executable"])
        self.assertEqual(response["target"],"nexo-gateway")
        self.assertIn("impact",response)
        self.assertEqual(len(response["manifest_sha256"]),64)
        self.assertEqual(file_jobs.claim(self.device,self.secret),{})
        with file_jobs.db_open() as db:
            plans=admin_plans.recent(db)
            self.assertEqual(len(plans),1)
            self.assertEqual(plans[0][3],"nexo-gateway")
            self.assertEqual(plans[0][11],"preview_only")
            self.assertEqual(command_audit.recent(db)[0]["event"],
                             "admin_plan_prepared")
            self.assertTrue(command_audit.verify(db)["ok"])
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='nexo_file_jobs'"
            ).fetchone()[0],1)  # claim() may create a file-jobs table, no job
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM nexo_file_jobs").fetchone()[0],0)

    def test_no_execution_entrypoint(self):
        for a in (("docker.restart","nexo-gateway"),
                  ("systemd.restart","nexo-linux-agent.service"),
                  ("git.fetch","nexo-commander")):
            with self.assertRaises(PermissionError):
                admin_plans.execute_plan(*a)

    def test_exact_catalog_rejects_other_resources_and_actions(self):
        for operation,target in (
            ("docker.restart","somos-enigma"),
            ("docker.restart","nexo-gateway;sh"),
            ("docker.remove","nexo-gateway"),
            ("docker.exec","nexo-agent-hub"),
            ("systemd.restart","sshd.service"),
            ("systemd.disable","nexo-linux-agent.service"),
            ("git.reset","nexo-commander"),
        ):
            self.assertIn("error",self.plan(operation,target))
        self.assertEqual(file_jobs.claim(self.device,self.secret),{})

    def test_unhashable_parameters_are_refused(self):
        for operation,target in (([], "nexo-gateway"),
                                 ("docker.restart", []),
                                 (None, "nexo-gateway")):
            reply=self.plan(operation,target)
            self.assertIn("error",reply)
        self.assertEqual(file_jobs.claim(self.device,self.secret),{})

    def test_preview_is_tied_to_expected_vps(self):
        with file_jobs.db_open() as db:
            db.execute("UPDATE devices SET hostname='other-host' WHERE device_id=?",
                       (self.device,))
        self.assertIn("error",self.plan())

    def test_windows_disallowed(self):
        with file_jobs.db_open() as db:
            db.execute("UPDATE devices SET platform='Windows' WHERE device_id=?",
                       (self.device,))
        self.assertIn("error",self.plan())

    def test_no_remote_completion_or_approval(self):
        p=self.plan()
        # The existing owner action router handles only file/command requests;
        # it must not turn preview IDs into grants or queued mutations.
        with file_jobs.db_open() as db:
            self.assertFalse(approval_portal.apply_action(
                db,action="approve",request_id=p["plan_id"]))
            self.assertTrue(command_audit.verify(db)["ok"])
        self.assertEqual(file_jobs.claim(self.device,self.secret),{})

    def test_html_escaping_and_no_execute_button(self):
        self.plan(description="<script>alert('bad')</script>")
        with file_jobs.db_open() as db:
            html=approval_portal.owner_dashboard(db,"fake-csrf")
            self.assertIn("&lt;script&gt;",html)
            self.assertIn("Planos administrativos (somente prévia)",html)
            self.assertIn("Prévia sem execução",html)
            self.assertNotIn("Executar plano administrativo",html)

    def test_audit_url_requires_valid_session(self):
        class FakeMCP:
            def __init__(self):self.routes={}
            def custom_route(self,path,methods):
                def dec(fn):
                    self.routes[path,tuple(methods)]=fn
                    return fn
                return dec
        owner=FakeMCP()
        old=approval_portal.ENABLED
        approval_portal.ENABLED=True
        try:
            approval_portal.attach(owner)
            view=owner.routes["/approve/audit",("GET",)]
            def request(cookie=""):
                headers=[(b"cookie",cookie.encode())] if cookie else []
                async def receive():
                    return {"type":"http.request","body":b"","more_body":False}
                return Request({"type":"http","method":"GET","path":"/approve/audit",
                                "headers":headers,"query_string":b"","scheme":"https"},
                               receive)
            async def check():
                logged_out=await view(request())
                self.assertEqual(logged_out.status_code,200)
                self.assertIn("Entrar com GitHub",logged_out.body.decode())
                with file_jobs.db_open() as db:
                    token=approval_portal.begin_session(db)
                authenticated=await view(request(
                    approval_portal.SESSION_COOKIE+"="+token))
                self.assertEqual(authenticated.status_code,200)
                self.assertIn("Auditoria de comandos",authenticated.body.decode())
            asyncio.run(check())
        finally:
            approval_portal.ENABLED=old


if __name__=="__main__":
    unittest.main()
