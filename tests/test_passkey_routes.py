"""Passkey website security checks. Verifier remains opt-in and uninstalled."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from starlette.requests import Request
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))
import approval_portal as portal
import passkey_routes as web
import device_registry


class FakeMCP:
    def __init__(self):self.routes={}
    def custom_route(self,path,methods):
        def wrap(fn):
            self.routes[path,tuple(methods)]=fn
            return fn
        return wrap


def req(method,path,body=b"",cookie="",origin="",csrf="",content_type="application/json"):
    headers=[(b"content-type",content_type.encode())]
    if cookie:headers.append((b"cookie",cookie.encode()))
    if origin:headers.append((b"origin",origin.encode()))
    if csrf:headers.append((b"x-nexo-csrf",csrf.encode()))
    async def receive():return {"type":"http.request","body":body,"more_body":False}
    return Request({"type":"http","method":method,"path":path,
                    "headers":headers,"query_string":b"","scheme":"https"},
                   receive)


class PasskeyRouteTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.original=device_registry.DB
        self.enabled=web.ENABLED
        self.portal_enabled=portal.ENABLED
        self.base=portal.BASE
        device_registry.DB=Path(self.temp.name)/"db.sqlite3"
        self.mcp=FakeMCP()
        web.ENABLED=True
        portal.ENABLED=True
        portal.BASE="https://nexo.neuro-diagnosis.tech"
        web.attach(self.mcp)
        self.view=self.mcp.routes["/approve/passkeys",("GET",)]
        self.api=self.mcp.routes["/approve/passkeys/api",("POST",)]
        with portal._db() as db:
            self.session=portal.begin_session(db)
            self.csrf=portal.get_session(db,req("GET","/approve",
                    cookie=portal.SESSION_COOKIE+"="+self.session))[0]
        self.cookie=portal.SESSION_COOKIE+"="+self.session

    def tearDown(self):
        web.ENABLED=self.enabled
        portal.ENABLED=self.portal_enabled
        portal.BASE=self.base
        device_registry.DB=self.original
        self.temp.cleanup()

    def run_api(self,body,cookie=None,csrf=None,origin=None):
        return asyncio.run(self.api(req("POST","/approve/passkeys/api",
            body=json.dumps(body).encode("utf-8"),
            cookie=self.cookie if cookie is None else cookie,
            csrf=self.csrf if csrf is None else csrf,
            origin=portal.BASE if origin is None else origin)))

    def test_anonymous_cannot_view_personal_plan(self):
        result=asyncio.run(self.view(req("GET","/approve/passkeys")))
        self.assertEqual(result.status_code,200)
        self.assertIn("Entrar com GitHub",result.body.decode())
        self.assertNotIn("Cadastrar passkey",result.body.decode())

    def test_authenticated_screen_displays_preview_warning(self):
        result=asyncio.run(self.view(req("GET","/approve/passkeys",cookie=self.cookie)))
        self.assertEqual(result.status_code,200)
        data=result.body.decode()
        self.assertIn("Cadastrar passkey",data)
        self.assertIn("NÃO executa",data)
        self.assertIn("script-src 'self'",result.headers["content-security-policy"])
        self.assertNotIn("unsafe-eval",result.headers["content-security-policy"])

    def test_cross_origin_csrf_and_expired_session_denied(self):
        payload={"action":"begin_enrollment","bootstrap_token":"dummy"}
        self.assertEqual(self.run_api(payload,origin="https://evil.example").status_code,403)
        self.assertEqual(self.run_api(payload,csrf="incorrect").status_code,403)
        self.assertEqual(self.run_api(payload,cookie="").status_code,401)
        with portal._db() as db:
            db.execute("DELETE FROM nexo_portal_sessions_v2")
        self.assertEqual(self.run_api(payload).status_code,401)

    def test_invalid_action_has_no_side_effects(self):
        response=self.run_api({"action":"execute","target":"nexo-gateway"})
        self.assertEqual(response.status_code,400)
        self.assertEqual(json.loads(response.body)["error"],"Unsupported action")
        with portal._db() as db:
            self.assertFalse(db.execute("""SELECT name FROM sqlite_master
                WHERE type='table' AND name='nexo_passkey_proofs'""").fetchone())

    def test_github_session_without_bootstrap_cannot_enroll(self):
        with patch.dict("os.environ",{
                "NEXO_PUBLIC_BASE_URL":"https://nexo.neuro-diagnosis.tech",
                "NEXO_PASSKEY_BOOTSTRAP_SHA256":""}):
            response=self.run_api({
                "action":"begin_enrollment","bootstrap_token":"not-the-secret"})
        self.assertEqual(response.status_code,400)
        self.assertIn("error",json.loads(response.body))

    def test_confirmation_does_not_imply_privilege(self):
        # Web endpoint has no action named execute even if given a plausible
        # plan id and a forged WebAuthn boolean.
        for name in ("approve","execute","authorize_root","restart_docker"):
            response=self.run_api({
                "action":name,"plan_id":"00000000-0000-4000-8000-000000000000",
                "user_verified":True})
            self.assertEqual(response.status_code,400)

    def test_feature_disabled_by_default(self):
        web.ENABLED=False
        response=asyncio.run(self.view(req("GET","/approve/passkeys",
                                        cookie=self.cookie)))
        self.assertEqual(response.status_code,404)


if __name__=="__main__":
    unittest.main()
