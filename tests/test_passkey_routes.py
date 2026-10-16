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

    def test_readonly_plan_button_is_explicit_and_separate_from_preview(self):
        import time
        import uuid
        original=web.readonly_bridge.ENABLED
        web.readonly_bridge.ENABLED=True
        try:
            with portal._db() as db:
                from admin_plans import init
                init(db)
                now=int(time.time())
                plan=str(uuid.uuid4())
                db.execute("""INSERT INTO devices(device_id,hostname,platform,
                    secret_hash,enrolled_at,last_seen,agent_version)
                    VALUES (?,?,?,?,?,?,?)""",(
                    web.readonly_bridge.OWNER_VPS_ID,"bta","linux",
                    "a"*64,now,now,"linux-0.4.1"))
                db.execute("""INSERT INTO nexo_admin_plans
                    (plan_id,device_id,task_id,operation,target,description,
                     risk,impact,validation,manifest_sha256,created,expires)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",(
                    plan,web.readonly_bridge.OWNER_VPS_ID,"readonly-test",
                    "git.status","nexo-commander","Apenas consultar",
                    "low","consulta","sem mudança","f"*64,now,now+300))
            response=asyncio.run(self.view(req(
                "GET","/approve/passkeys",cookie=self.cookie)))
            page=response.body.decode()
            self.assertIn('data-readonly-plan="'+plan+'"',page)
            self.assertIn("Autorizar consulta Git (biometria)",page)
            self.assertIn("executará somente",page)
            self.assertNotIn('data-broker-plan="'+plan+'"',page)
        finally:
            web.readonly_bridge.ENABLED=original

    def test_readonly_api_preserves_owner_session_origin_and_csrf(self):
        from unittest.mock import AsyncMock
        for body in ({"action":"begin_readonly","plan_id":"fake"},
                     {"action":"complete_readonly","challenge_id":"fake",
                      "response":{}}):
            self.assertEqual(self.run_api(body,cookie="").status_code,401)
            self.assertEqual(self.run_api(body,csrf="bad").status_code,403)
            self.assertEqual(self.run_api(body,
                origin="https://malicious.example").status_code,403)
        with patch.object(web.readonly_bridge,"begin",
              new_callable=AsyncMock,return_value={"error":"Disabled"}) as begin:
            response=self.run_api({"action":"begin_readonly","plan_id":"fake"})
            self.assertEqual(response.status_code,400)
            begin.assert_awaited_once()
        with patch.object(web.readonly_bridge,"finish",
              new_callable=AsyncMock,return_value={"error":"Disabled"}) as finish:
            response=self.run_api({"action":"complete_readonly",
                "challenge_id":"fake","response":{}})
            self.assertEqual(response.status_code,400)
            finish.assert_awaited_once()

    def test_readonly_browser_never_treats_biometrics_as_command_success(self):
        js=web.JS_SOURCE
        self.assertIn('data-readonly-plan',js)
        self.assertIn('action: "begin_readonly"',js)
        self.assertIn('action: "complete_readonly"',js)
        self.assertIn('finished.modified !== false',js)
        self.assertIn('finished.executed !== true',js)

    def test_page_reload_recovers_pending_receipt_without_new_button(self):
        import time
        import uuid
        original=web.readonly_bridge.ENABLED
        web.readonly_bridge.ENABLED=True
        try:
            now=int(time.time())
            plan_id=str(uuid.uuid4())
            challenge_id=str(uuid.uuid4())
            with portal._db() as db:
                from admin_plans import init as init_plans
                init_plans(db)
                web.readonly_bridge.init(db)
                db.execute("""INSERT INTO devices(device_id,hostname,platform,
                    secret_hash,enrolled_at,last_seen,agent_version)
                    VALUES (?,?,?,?,?,?,?)""",
                    (web.readonly_bridge.OWNER_VPS_ID,"bta","linux",
                     "a"*64,now,now,"linux-0.4.1"))
                db.execute("""INSERT INTO nexo_admin_plans
                    (plan_id,device_id,task_id,operation,target,description,risk,
                     impact,validation,manifest_sha256,created,expires)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (plan_id,web.readonly_bridge.OWNER_VPS_ID,"readonly-test",
                     "git.status","nexo-commander","Read-only verification",
                     "low","inspect","none","f"*64,now,now+300))
                db.execute("""INSERT INTO nexo_readonly_web_ceremonies(
                    challenge_id,plan_id,session_hash,expires,
                    consumed,pending_job_id) VALUES (?,?,?,?,1,?)""",
                    (challenge_id,plan_id,portal._hash(self.session),
                     now+90,str(uuid.uuid4())))
            response=asyncio.run(self.view(req(
                "GET","/approve/passkeys",cookie=self.cookie)))
            self.assertEqual(response.status_code,200)
            page=response.body.decode()
            self.assertIn('data-readonly-pending="'+challenge_id+'"',page)
            self.assertNotIn('data-readonly-plan="'+plan_id+'"',page)
        finally:
            web.readonly_bridge.ENABLED=original

    def test_readonly_status_lookup_requires_owner_session_and_csrf(self):
        import uuid
        challenge=str(uuid.uuid4())
        payload={"action":"readonly_status","challenge_id":challenge}
        self.assertEqual(self.run_api(payload,cookie="").status_code,401)
        self.assertEqual(self.run_api(payload,csrf="bad").status_code,403)
        self.assertEqual(self.run_api(payload,
            origin="https://untrusted.example").status_code,403)
        with patch.object(web.readonly_bridge,"status",return_value={
                "state":"pending_confirmation","executed":None}) as lookup:
            reply=self.run_api(payload)
            self.assertEqual(reply.status_code,200)
            self.assertEqual(json.loads(reply.body)["state"],
                             "pending_confirmation")
            lookup.assert_called_once()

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
        self.assertIn("NÃO reinicia",data)
        self.assertIn("Passkey ainda NÃO cadastrada no servidor",data)
        self.assertIn('id="enrollment-feedback"',data)
        self.assertLess(data.index('id="register-passkey"'),data.index('id="enrollment-feedback"'))
        self.assertIn("script-src 'self'",result.headers["content-security-policy"])
        self.assertNotIn("unsafe-eval",result.headers["content-security-policy"])

    def test_broker_proof_is_one_button_with_local_receipt_and_persistent_success(self):
        import time
        import uuid
        from command_audit import digest
        from passkey_stepup import init as init_passkey
        original_bridge=web.broker_bridge.ENABLED
        web.broker_bridge.ENABLED=True
        try:
            with portal._db() as db:
                from admin_plans import init as init_plans
                init_plans(db)
                init_passkey(db)
                web.broker_bridge.init(db)
                db.execute("""INSERT INTO devices
                    (device_id,hostname,platform,secret_hash,enrolled_at,last_seen,
                     agent_version) VALUES (?,?,?,?,?,?,?)""",
                    (web.broker_bridge.OWNER_VPS_ID,"bta","linux","c"*64,
                     int(time.time()),int(time.time()),"linux-0.4.1"))
                now=int(time.time())
                ids=[str(uuid.uuid4()),str(uuid.uuid4())]
                for index,pid in enumerate(ids):
                    db.execute("""INSERT INTO nexo_admin_plans
                        (plan_id,device_id,task_id,operation,target,description,
                         risk,impact,validation,manifest_sha256,created,expires)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (pid,web.broker_bridge.OWNER_VPS_ID,"proof-"+str(index),
                         "docker.restart","nexo-gateway","preview",
                         "high","would restart","check", "f"*64,
                         now+index,now+300))
                db.execute("""INSERT INTO nexo_broker_web_ceremonies
                    (challenge_id,plan_id,session_hash,expires,consumed,verified_at)
                    VALUES (?,?,?,?,1,?)""",
                    (str(uuid.uuid4()),ids[0],"a"*64,now+90,now))
            view=asyncio.run(self.view(req(
                "GET","/approve/passkeys",cookie=self.cookie)))
            page=view.body.decode()
            self.assertIn("Teste de assinatura no celular",page)
            self.assertIn("Outros testes ativos (1)",page)
            self.assertEqual(page.count("Validar biometria no broker (teste)"),1)
            self.assertEqual(page.count('data-plan-feedback'),2)
            self.assertNotIn('data-passkey-plan=',page)
            self.assertIn("Assinatura confirmada pelo broker",page)
            self.assertIn("Nenhuma operação será executada",page)
            self.assertLess(page.index('data-broker-plan='),page.index('data-plan-feedback'))
        finally:
            web.broker_bridge.ENABLED=original_bridge

    def test_browser_handles_used_challenge_and_shows_feedback_in_card(self):
        js=web.JS_SOURCE
        self.assertIn("Plan already challenged",js)
        self.assertIn("Solicite uma nova tarefa",js)
        self.assertIn('button.closest("article")',js)
        self.assertIn("Assinatura confirmada ✓",js)
        self.assertIn("if (!verified)",js)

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

    def test_server_status_reflects_committed_credential_not_android_dialog(self):
        original=self.run_api({"action":"status"})
        self.assertEqual(original.status_code,200)
        self.assertEqual(json.loads(original.body),
                         {"enrolled":False,"created_at":None,"can_enroll":True})
        with portal._db() as db:
            from passkey_stepup import init
            init(db)
            db.execute("""INSERT INTO nexo_passkey_credentials
                         (credential_id,public_key,sign_count,created)
                         VALUES (?,?,?,?)""",
                       ("owner-test-passkey",b"public-test-data",0,1234567))
        updated=self.run_api({"action":"status"})
        payload=json.loads(updated.body)
        self.assertTrue(payload["enrolled"])
        self.assertFalse(payload["can_enroll"])
        self.assertEqual(payload["created_at"],1234567)
        self.assertNotIn("owner-test-passkey",updated.body.decode())
        view=asyncio.run(self.view(
            req("GET","/approve/passkeys",cookie=self.cookie)))
        rendered=view.body.decode()
        self.assertIn("Passkey cadastrada e confirmada no servidor",rendered)
        self.assertNotIn('id="register-passkey"',rendered)
        self.assertNotIn('id="bootstrap-token"',rendered)

    def test_status_requires_real_owner_session_and_csrf(self):
        self.assertEqual(self.run_api({"action":"status"},cookie="").status_code,401)
        self.assertEqual(self.run_api({"action":"status"},csrf="wrong").status_code,403)
        self.assertEqual(self.run_api({"action":"status"},origin="https://evil.example").status_code,403)

    def test_browser_has_immediate_success_and_failure_messages(self):
        js=web.JS_SOURCE
        self.assertIn("Passkey cadastrada com sucesso",js)
        self.assertIn("Passkey ainda NÃO cadastrada",js)
        self.assertIn("O segredo não conferiu",js)
        self.assertIn("O NEXO recusou a validação",js)
        self.assertIn("const verified = await api({ action: \"status\" })",js)
        self.assertIn('register.textContent = "Aguardando biometria..."',js)
        self.assertIn('register.textContent = "Confirmando no servidor..."',js)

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
