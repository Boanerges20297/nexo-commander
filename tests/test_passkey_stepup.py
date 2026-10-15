"""NEXO passkey backend tests: staging only (no real authenticator attached).

Mocked py_webauthn return objects test ceremony storage and replay defenses;
actual WebAuthn signature validation still needs dependency + browser/hardware
integration testing before this feature can be enabled in production.
"""
from pathlib import Path
import hashlib
import os
import sqlite3
import sys
import tempfile
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))
import admin_plans
import device_registry
import passkey_stepup as stepup
from command_audit import digest


class StepUpTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.db=sqlite3.connect(str(Path(self.tmp.name)/"passkeys.sqlite3"),
                                isolation_level=None)
        self.owner_session=hashlib.sha256(b"owner session").hexdigest()
        self.other_session=hashlib.sha256(b"other session").hexdigest()
        self.secret="a-very-long-random-bootstrap-token-"+"x"*42
        self.patchenv=patch.dict(os.environ,{
           "NEXO_PUBLIC_BASE_URL":"https://nexo.neuro-diagnosis.tech",
           "NEXO_PASSKEY_BOOTSTRAP_SHA256":hashlib.sha256(
               self.secret.encode()).hexdigest()})
        self.patchenv.start()
        self.identity=patch.object(stepup,"_registration_options",
                                  return_value={"challenge":"challenge","rp":{"id":"nexo.neuro-diagnosis.tech"}})
        self.identity.start()
        self.authopts=patch.object(stepup,"_authentication_options",
                                   return_value={"challenge":"challenge","rpId":"nexo.neuro-diagnosis.tech"})
        self.authopts.start()
        self.device=str(uuid.uuid4())
        self.plan=str(uuid.uuid4())
        admin_plans.init(self.db)
        data={"device_id":self.device,"task_id":"nexo-restart-check",
              "operation":"docker.restart","target":"nexo-gateway",
              "description":"Preview only","risk":"high",
              "impact":"temporary","validation":"health","executable":False}
        self.db.execute("""INSERT INTO nexo_admin_plans
           (plan_id,device_id,task_id,operation,target,description,risk,
            impact,validation,manifest_sha256,created,expires)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (self.plan,self.device,data["task_id"],data["operation"],data["target"],
             data["description"],data["risk"],data["impact"],data["validation"],
             digest(data),100,1000))
        stepup.init(self.db)
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_passkey_credentials").fetchone()[0],0)

    def tearDown(self):
        self.authopts.stop()
        self.identity.stop()
        self.patchenv.stop()
        self.db.close()
        self.tmp.cleanup()

    def verified_enrollment(self):
        return SimpleNamespace(credential_id=b"owner-credential",
                               credential_public_key=b"valid-COSE-key",
                               sign_count=0,user_verified=True)

    def register(self):
        start=stepup.begin_enrollment(self.db,self.owner_session,self.secret,now=100)
        self.assertIn("ceremony_id",start)
        with patch.object(stepup,"_verify_registration",
                          return_value=self.verified_enrollment()) as verification:
            result=stepup.complete_enrollment(self.db,self.owner_session,
                 start["ceremony_id"],{"type":"public-key","id":"test"},now=101)
            self.assertEqual(verification.call_args.kwargs["origin"],
                             "https://nexo.neuro-diagnosis.tech")
            self.assertEqual(verification.call_args.kwargs["rp_id"],
                             "nexo.neuro-diagnosis.tech")
        self.assertTrue(result["enrolled"])
        return start

    def test_bootstrap_mandatory_despite_owner_session(self):
        for value in ("",None,"guess-that-github-session-enough"):
            self.assertIn("error",stepup.begin_enrollment(
                self.db,self.owner_session,value,now=100))
        with self.assertRaises(ValueError):
            stepup.begin_enrollment(self.db,"not-a-valid-hash",self.secret,now=100)
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_passkey_credentials").fetchone()[0],0)

    def test_registration_one_use_and_owner_session_bound(self):
        start=stepup.begin_enrollment(self.db,self.owner_session,self.secret,now=100)
        with patch.object(stepup,"_verify_registration",
                          return_value=self.verified_enrollment()):
            wrong=stepup.complete_enrollment(
                self.db,self.other_session,start["ceremony_id"],
                {"id":"test"},now=101)
            self.assertIn("error",wrong)
            done=stepup.complete_enrollment(
                self.db,self.owner_session,start["ceremony_id"],
                {"id":"test"},now=102)
            self.assertTrue(done["enrolled"])
            replay=stepup.complete_enrollment(
                self.db,self.owner_session,start["ceremony_id"],
                {"id":"test"},now=103)
            self.assertIn("error",replay)
        self.assertIn("error",stepup.begin_enrollment(
            self.db,self.owner_session,self.secret,now=104))

    def test_expired_registration_rejected(self):
        start=stepup.begin_enrollment(self.db,self.owner_session,self.secret,now=100)
        with patch.object(stepup,"_verify_registration") as verifier:
            result=stepup.complete_enrollment(self.db,self.owner_session,
                start["ceremony_id"],{"id":"x"},now=100+stepup.REG_TTL)
        self.assertIn("error",result)
        verifier.assert_not_called()

    def test_unverified_registration_refused(self):
        start=stepup.begin_enrollment(self.db,self.owner_session,self.secret,now=100)
        fake=self.verified_enrollment()
        fake.user_verified=False
        with patch.object(stepup,"_verify_registration",return_value=fake):
            self.assertIn("error",stepup.complete_enrollment(
                self.db,self.owner_session,start["ceremony_id"],
                {"id":"x"},now=102))
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_passkey_credentials").fetchone()[0],0)

    def test_complete_registration_duplicate_refused(self):
        self.register()
        self.assertEqual(self.db.execute(
            "SELECT used FROM nexo_passkey_bootstrap").fetchone()[0],1)
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_passkey_credentials").fetchone()[0],1)

    def test_outstanding_ceremonies_are_limited(self):
        for _ in range(stepup.MAX_ACTIVE_CEREMONIES):
            start=stepup.begin_enrollment(
                self.db,self.owner_session,self.secret,now=100)
            self.assertIn("ceremony_id",start)
        self.assertIn("error",stepup.begin_enrollment(
            self.db,self.owner_session,self.secret,now=101))
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_passkey_credentials").fetchone()[0],0)

    def test_missing_passkey_disables_stepup(self):
        self.assertIn("error",stepup.begin_stepup(
            self.db,self.owner_session,self.plan,now=105))

    def test_plan_challenge_exact_scope_and_verification(self):
        self.register()
        start=stepup.begin_stepup(self.db,self.owner_session,self.plan,now=105)
        self.assertEqual(start["plan"]["target"],"nexo-gateway")
        self.assertEqual(start["plan"]["operation"],"docker.restart")
        self.assertEqual(start["expires_in"],90)
        b64=stepup._b64(b"owner-credential")
        verified=SimpleNamespace(
            user_verified=True,credential_id=b"owner-credential",new_sign_count=0)
        with patch.object(stepup,"_verify_authentication",
                          return_value=verified) as verifier:
            result=stepup.complete_stepup(
                self.db,self.owner_session,start["ceremony_id"],{"id":b64},now=106)
            self.assertEqual(verifier.call_args.kwargs["rp_id"],
                             "nexo.neuro-diagnosis.tech")
            self.assertEqual(verifier.call_args.kwargs["origin"],
                             "https://nexo.neuro-diagnosis.tech")
        self.assertTrue(result["verified"])
        self.assertFalse(result["executable"])
        self.assertEqual(result["state"],"preview_verified")
        self.assertIn("error",stepup.complete_stepup(
            self.db,self.owner_session,start["ceremony_id"],{"id":b64},now=107))

    def test_stepup_fails_if_target_or_digest_modified(self):
        self.register()
        start=stepup.begin_stepup(self.db,self.owner_session,self.plan,now=105)
        self.db.execute("UPDATE nexo_admin_plans SET target='nexo-agent-hub' WHERE plan_id=?",
                        (self.plan,))
        with patch.object(stepup,"_verify_authentication") as verifier:
            result=stepup.complete_stepup(
                self.db,self.owner_session,start["ceremony_id"],
                {"id":stepup._b64(b"owner-credential")},now=110)
        self.assertIn("error",result)
        verifier.assert_not_called()

    def test_stepup_expires_and_is_session_bound(self):
        self.register()
        start=stepup.begin_stepup(self.db,self.owner_session,self.plan,now=105)
        cid=start["ceremony_id"]
        credential={"id":stepup._b64(b"owner-credential")}
        self.assertIn("error",stepup.complete_stepup(
            self.db,self.other_session,cid,credential,now=106))
        self.assertIn("error",stepup.complete_stepup(
            self.db,self.owner_session,cid,credential,now=195))

    def test_stepup_rejects_unknown_authenticator(self):
        self.register()
        started=stepup.begin_stepup(self.db,self.owner_session,self.plan,now=105)
        with patch.object(stepup,"_verify_authentication") as verifier:
            result=stepup.complete_stepup(
                self.db,self.owner_session,started["ceremony_id"],
                {"id":"attacker-credential"},now=106)
        self.assertIn("error",result)
        verifier.assert_not_called()

    def test_signature_counter_replay_protection(self):
        self.register()
        cid=stepup._b64(b"owner-credential")
        self.db.execute("UPDATE nexo_passkey_credentials SET sign_count=3 WHERE credential_id=?",
                        (cid,))
        started=stepup.begin_stepup(self.db,self.owner_session,self.plan,now=105)
        fake=SimpleNamespace(
            user_verified=True,credential_id=b"owner-credential",new_sign_count=3)
        with patch.object(stepup,"_verify_authentication",return_value=fake):
            result=stepup.complete_stepup(
                self.db,self.owner_session,started["ceremony_id"],{"id":cid},now=106)
        self.assertIn("error",result)
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_passkey_proofs").fetchone()[0],0)

    def test_origin_must_be_exact_https(self):
        for origin in ("http://nexo.neuro-diagnosis.tech",
                       "https://nexo.neuro-diagnosis.tech.evil.example",
                       "https://nexo.neuro-diagnosis.tech/path",
                       "https://evil.example"):
            with patch.dict(os.environ,{"NEXO_PUBLIC_BASE_URL":origin}):
                # Unknown origin is refused as configured rather than silently
                # allowing a parent domain or cleartext RP.
                with self.assertRaises(ValueError):
                    stepup.rp_config()


if __name__=="__main__":
    unittest.main()
