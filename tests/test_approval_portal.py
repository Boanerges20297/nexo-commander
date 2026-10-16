"""Approval portal: owner identity boundary, CSRF and approval transitions."""
import asyncio
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlencode
from starlette.requests import Request

HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE/"gateway"))
import device_registry
import approval_portal as portal
from task_approvals import active_task
import terminal_audit
import terminal_policy

class FakeMCP:
    def __init__(self): self.routes={}
    def custom_route(self,path,methods):
        def register(fn):
            self.routes[path,tuple(methods)]=fn
            return fn
        return register

def request(method,path,*,cookie="",origin="",data=None,fetch_site="",fetch_mode="",referer=""):
    raw=urlencode(data or {}).encode()
    headers=[(b"content-type",b"application/x-www-form-urlencoded")]
    if cookie: headers.append((b"cookie",cookie.encode()))
    if origin: headers.append((b"origin",origin.encode()))
    if referer: headers.append((b"referer",referer.encode()))
    if fetch_site: headers.append((b"sec-fetch-site",fetch_site.encode()))
    if fetch_mode: headers.append((b"sec-fetch-mode",fetch_mode.encode()))
    async def receive():return {"type":"http.request","body":raw,"more_body":False}
    return Request({"type":"http","method":method,"path":path,
                    "headers":headers,"query_string":b"","scheme":"https"},receive)

class OwnerPortalTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.orig_db=device_registry.DB
        self.orig_enabled=portal.ENABLED
        self.orig_base=portal.BASE
        portal.BASE="https://nexo.neuro-diagnosis.tech"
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
        portal.BASE=self.orig_base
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
    def test_session_is_hard_limited_to_fifteen_minutes(self):
        self.assertEqual(portal.SESSION_SECONDS, 900)
        self.assertTrue(portal.SESSION_COOKIE.endswith("-v2"))
        started=1_700_000_000
        with patch.object(portal.time, "time", return_value=started):
            with portal._db() as db:
                token=portal.begin_session(db)
                dbrow=db.execute(
                    "SELECT issued_at,expires FROM nexo_portal_sessions_v2"
                ).fetchone()
                self.assertEqual(dbrow, (started, started+900))
        req=request("GET","/approve",cookie=portal.SESSION_COOKIE+"="+token)
        with patch.object(portal.time, "time", return_value=started+899):
            with portal._db() as db:
                self.assertIsNotNone(portal.get_session(db,req))
        with patch.object(portal.time, "time", return_value=started+900):
            with portal._db() as db:
                self.assertIsNone(portal.get_session(db,req))

    def test_legacy_six_hour_session_cannot_log_in(self):
        legacy= "Z" * 43
        with portal._db() as db:
            portal.init(db)
            db.execute("""CREATE TABLE IF NOT EXISTS nexo_portal_sessions (
                session_hash TEXT PRIMARY KEY, csrf TEXT, expires INTEGER)""")
            db.execute("INSERT INTO nexo_portal_sessions VALUES (?,?,?)",
                       (portal._hash(legacy),"old-csrf",2_147_000_000))
            self.assertIsNone(portal.get_session(db,request(
                "GET","/approve",cookie="__Host-nexo-owner-session="+legacy)))
            self.assertIsNone(portal.get_session(db,request(
                "GET","/approve",cookie=portal.SESSION_COOKIE+"="+legacy)))

    def test_expired_session_cannot_approve_even_with_correct_csrf(self):
        rid=self.queue()["request_id"]
        started=1_700_000_000
        with patch.object(portal.time, "time", return_value=started):
            with portal._db() as db:
                token=portal.begin_session(db)
                csrf=portal.get_session(db,request("GET","/approve",
                    cookie=portal.SESSION_COOKIE+"="+token))[0]
        async def verify():
            resp=await self.post(request("POST","/approve/action",
                cookie=portal.SESSION_COOKIE+"="+token,
                origin=portal.BASE,
                data={"csrf":csrf,"action":"approve","request_id":rid}))
            self.assertEqual(resp.status_code,303)
            self.assertEqual(resp.headers.get("location"),"/approve")
        with patch.object(portal.time, "time", return_value=started+901):
            asyncio.run(verify())
        with portal._db() as db:
            self.assertEqual(db.execute("SELECT status FROM nexo_portal_requests "
                "WHERE request_id=?",(rid,)).fetchone()[0],"pending")
            self.assertIsNone(active_task(db,device_id=self.device,operation="write_text"))

    def test_logout_invalidates_active_session(self):
        with portal._db() as db:
            token=portal.begin_session(db)
            csrf=portal.get_session(db,request("GET","/approve",
                cookie=portal.SESSION_COOKIE+"="+token))[0]
        async def logout():
            result=await self.post(request("POST","/approve/action",
                cookie=portal.SESSION_COOKIE+"="+token,origin=portal.BASE,
                data={"csrf":csrf,"action":"logout"}))
            self.assertEqual(result.status_code,303)
            self.assertEqual(result.headers.get("location"),"/approve/signed-out")
            self.assertIn(portal.SESSION_COOKIE+"=",result.headers.get("set-cookie",""))
            self.assertIn("Max-Age=0",result.headers.get("set-cookie",""))
            login_view=await self.get(request("GET","/approve",
                cookie=portal.SESSION_COOKIE+"="+token))
            self.assertEqual(login_view.status_code,200)
            self.assertIn("Entrar com GitHub",login_view.body.decode("utf-8"))
            self.assertNotIn("Autorizações ativas",login_view.body.decode("utf-8"))
            after_logout=await self.post(request("POST","/approve/action",
                cookie=portal.SESSION_COOKIE+"="+token,origin=portal.BASE,
                data={"csrf":csrf,"action":"approve","request_id":""}))
            self.assertEqual(after_logout.status_code,303)
            self.assertEqual(after_logout.headers.get("location"),"/approve")
        asyncio.run(logout())
        with portal._db() as db:
            self.assertIsNone(portal.get_session(db,request("GET","/approve",
                cookie=portal.SESSION_COOKIE+"="+token)))

    def test_signed_out_page_does_not_start_oauth(self):
        signed_out=self.fake.routes["/approve/signed-out",("GET",)]
        async def verify():
            response=await signed_out(request("GET","/approve/signed-out"))
            self.assertEqual(response.status_code,200)
            self.assertIn("Sessão encerrada",response.body.decode("utf-8"))
            self.assertIn("/approve/login",response.body.decode("utf-8"))
            self.assertNotIn("github.com/login/oauth/authorize",
                             response.body.decode("utf-8"))
        asyncio.run(verify())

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
    def test_real_browser_approval_post_succeeds_with_origin(self):
        request_id = self.queue()["request_id"]
        with portal._db() as db:
            session = portal.begin_session(db)
            csrf = portal.get_session(db,request("GET","/approve",
                cookie=portal.SESSION_COOKIE+"="+session))[0]
        async def verify():
            response = await self.post(request("POST","/approve/action",
                cookie=portal.SESSION_COOKIE+"="+session,origin=portal.BASE,
                data={"csrf":csrf,"action":"approve","request_id":request_id}))
            self.assertEqual(response.status_code,303)
        asyncio.run(verify())
        with portal._db() as db:
            self.assertEqual(active_task(db,device_id=self.device,operation="write_text"),"test-write")

    def test_originless_chrome_form_post_uses_fetch_metadata(self):
        request_id = self.queue()["request_id"]
        with portal._db() as db:
            session = portal.begin_session(db)
            csrf = portal.get_session(db,request("GET","/approve",
                cookie=portal.SESSION_COOKIE+"="+session))[0]
        async def verify():
            response = await self.post(request("POST","/approve/action",
                cookie=portal.SESSION_COOKIE+"="+session,
                fetch_site="same-origin",fetch_mode="navigate",
                data={"csrf":csrf,"action":"reject","request_id":request_id}))
            self.assertEqual(response.status_code,303)
        asyncio.run(verify())
        with portal._db() as db:
            self.assertEqual(db.execute("SELECT status FROM nexo_portal_requests WHERE request_id=?",
                        (request_id,)).fetchone()[0],"rejected")
            self.assertIsNone(active_task(db,device_id=self.device,operation="write_text"))

    def test_external_origin_not_bypassed_by_fetch_metadata(self):
        request_id = self.queue()["request_id"]
        with portal._db() as db:
            session = portal.begin_session(db)
            csrf = portal.get_session(db,request("GET","/approve",
                cookie=portal.SESSION_COOKIE+"="+session))[0]
        async def verify():
            response = await self.post(request("POST","/approve/action",
                cookie=portal.SESSION_COOKIE+"="+session,origin="https://evil.example",
                fetch_site="same-origin",fetch_mode="navigate",
                data={"csrf":csrf,"action":"approve","request_id":request_id}))
            self.assertEqual(response.status_code,403)
        asyncio.run(verify())
        with portal._db() as db:
            self.assertIsNone(active_task(db,device_id=self.device,operation="write_text"))

    def test_privacy_browser_no_origin_headers_with_real_csrf(self):
        request_id=self.queue()["request_id"]
        with portal._db() as db:
            session=portal.begin_session(db)
            csrf=portal.get_session(db,request("GET","/approve",
                   cookie=portal.SESSION_COOKIE+"="+session))[0]
        async def verify():
            response=await self.post(request("POST","/approve/action",
                cookie=portal.SESSION_COOKIE+"="+session,
                data={"csrf":csrf,"action":"approve","request_id":request_id}))
            self.assertEqual(response.status_code,303)
        asyncio.run(verify())
        with portal._db() as db:
            self.assertEqual(active_task(db,device_id=self.device,operation="write_text"),"test-write")

    def test_cross_site_fetch_metadata_is_refused_even_with_real_csrf(self):
        request_id=self.queue()["request_id"]
        with portal._db() as db:
            session=portal.begin_session(db)
            csrf=portal.get_session(db,request("GET","/approve",
                   cookie=portal.SESSION_COOKIE+"="+session))[0]
        async def verify():
            response=await self.post(request("POST","/approve/action",
                cookie=portal.SESSION_COOKIE+"="+session,
                fetch_site="cross-site", fetch_mode="navigate",
                data={"csrf":csrf,"action":"approve","request_id":request_id}))
            self.assertEqual(response.status_code,403)
        asyncio.run(verify())
        with portal._db() as db:
            self.assertIsNone(active_task(db,device_id=self.device,operation="write_text"))

    def test_origin_absent_without_csrf_still_denied(self):
        request_id=self.queue()["request_id"]
        with portal._db() as db:
            session=portal.begin_session(db)
        async def verify():
            response=await self.post(request("POST","/approve/action",
                cookie=portal.SESSION_COOKIE+"="+session,
                data={"csrf":"guess","action":"approve","request_id":request_id}))
            self.assertEqual(response.status_code,403)
        asyncio.run(verify())
        with portal._db() as db:
            self.assertIsNone(active_task(db,device_id=self.device,operation="write_text"))

    def test_unauthenticated_and_csrf_fail_closed(self):
        self.queue()
        async def verify():
            no_session=await self.get(request("GET","/approve"))
            self.assertEqual(no_session.status_code,200)
            self.assertIn("Entrar com GitHub",no_session.body.decode("utf-8"))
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

    def test_audit_page_includes_remote_terminal_chain_and_escaped_preview(self):
        command="git status && echo <unsafe>\n"
        item=terminal_policy.classify(command)
        with portal._db() as db:
            db.execute("BEGIN IMMEDIATE")
            terminal_audit.append(
                db,event="queued",device_id=self.device,
                instance_id="instance",session_id="session",
                risk=item["risk"],command_sha256=item["command_sha256"],
                command_redacted=item["redacted"])
            db.execute("COMMIT")
            page=portal.owner_audit_page(db)
        self.assertIn("NEXO Remote",page)
        self.assertIn("Integridade da cadeia do terminal: verificada",page)
        self.assertIn("&lt;unsafe&gt;",page)
        self.assertNotIn("<unsafe>",page)

if __name__=="__main__":
    unittest.main()
