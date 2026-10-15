"""Approval portal: owner identity boundary, CSRF and approval transitions."""
import asyncio
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.parse import urlencode
from starlette.requests import Request

HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/"gateway"))
import device_registry
import approval_portal as portal
from task_approvals import active_task

class FakeMCP:
    def __init__(self): self.routes={}
    def custom_route(self,path,methods):
        def register(fn):
            self.routes[path,tuple(methods)]=fn
            return fn
        return register

def request(method,path,*,cookie="",origin="",data=None):
    raw=urlencode(data or {}).encode()
    headers=[(b"content-type",b"application/x-www-form-urlencoded")]
    if cookie: headers.append((b"cookie",cookie.encode()))
    if origin: headers.append((b"origin",origin.encode()))
    async def receive():return {"type":"http.request","body":raw,"more_body":False}
    return Request({"type":"http","method":method,"path":path,
                    "headers":headers,"query_string":b"","scheme":"https"},receive)

class OwnerPortalTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.orig_db=device_registry.DB
        self.orig_enabled=portal.ENABLED
        portal.ENABLED=True
        device_registry.DB=Path(self.temp.name)/"devices.sqlite3"
        self.device="404faafd-10c9-44fd-ac9a-159aa0d8ce78"
        self.assertTrue(device_registry.enroll_once(self.device,"bta","linux","a"*64))
        self.fake=FakeMCP()
        portal.attach(self.fake)
        self.post=self.fake.routes["/approve/action",("POST",)]
        self.get=self.fake.routes["/approve",("GET",)]
    def tearDown(self):
        portal.ENABLED=self.orig_enabled
        device_registry.DB=self.orig_db
        self.temp.cleanup()
    def queue(self):
        return portal.queue_request(device_id=self.device,task_id="test-write",
            description="<script>alert(1)</script>",operations=["write_text","patch_text"],valid_minutes=15)
    def test_request_is_never_grant(self):
        queued=self.queue()
        self.assertEqual(queued["status"],"pending")
        with portal._db() as db:
            self.assertIsNone(active_task(db,device_id=self.device,operation="write_text"))
            self.assertIn("&lt;script&gt;",portal.owner_dashboard(db,"csrf123"))
    def test_no_destructive_request(self):
        result=portal.queue_request(device_id=self.device,task_id="bad-command",
                                     description="drop",operations=["drop_database"])
        self.assertIn("error",result)
    def test_login_state_one_use(self):
        with portal._db() as db:
            state=portal.begin_login(db)
            self.assertFalse(portal.consume_login(db,state,"wrong"))
            self.assertTrue(portal.consume_login(db,state,state))
            self.assertFalse(portal.consume_login(db,state,state))
    def test_manual_approve_and_revoke(self):
        request_id=self.queue()["request_id"]
        with portal._db() as db:
            self.assertTrue(portal.apply_action(db,action="approve",request_id=request_id))
            self.assertFalse(portal.apply_action(db,action="approve",request_id=request_id))
            self.assertEqual(active_task(db,device_id=self.device,operation="write_text"),"test-write")
            self.assertTrue(portal.apply_action(db,action="revoke",request_id=request_id))
            self.assertIsNone(active_task(db,device_id=self.device,operation="write_text"))
    def test_unauthenticated_and_csrf_fail_closed(self):
        self.queue()
        async def verify():
            self.assertEqual((await self.get(request("GET","/approve"))).status_code,302)
            self.assertEqual((await self.post(request("POST","/approve/action",
                origin="https://example.com",data={"action":"approve"}))).status_code,403)
            with portal._db() as db:
                session=portal.begin_session(db)
            cookie=portal.SESSION_COOKIE+"="+session
            forged=request("POST","/approve/action",cookie=cookie,origin=portal.BASE,
                    data={"action":"approve","csrf":"forged","request_id":"not-a-uuid"})
            self.assertEqual((await self.post(forged)).status_code,403)
            cross=request("POST","/approve/action",cookie=cookie,origin="https://evil.test",
                    data={"action":"approve","csrf":"anything"})
            self.assertEqual((await self.post(cross)).status_code,403)
        asyncio.run(verify())

if __name__=="__main__":
    unittest.main()
