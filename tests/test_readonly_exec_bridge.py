"""Gateway read-only passkey bridge tests (not deployed)."""
import asyncio
import base64
import json
from contextlib import closing
from pathlib import Path
import os
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))
import admin_plans
import device_registry
import passkey_stepup
import readonly_exec_bridge as readonly
import file_jobs
from command_audit import digest


class GatewayReadonlyBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.previous_db=device_registry.DB
        self.previous_flag=readonly.ENABLED
        readonly.ENABLED=True
        device_registry.DB=Path(self.temp.name)/"gateway.sqlite"
        self.flags=patch.dict(os.environ,{
            "NEXO_READONLY_EXEC_ENABLED":"yes",
            "NEXO_READONLY_PLAN_SIGNING_ENABLED":"yes"})
        self.flags.start()
        self.key=Ed25519PrivateKey.generate()
        self.key_patch=patch.object(readonly.plan_signer,
                 "load_signing_key",return_value=self.key)
        self.key_patch.start()
        self.session="a"*64
        self.plan=str(uuid.uuid4())
        self.challenge=str(uuid.uuid4())
        self.challenge_bytes=os.urandom(32)
        self.challenge_b64=base64.urlsafe_b64encode(
            self.challenge_bytes).rstrip(b"=").decode()
        self.now=int(time.time())
        with closing(device_registry.connection()) as db:
            db.execute("""INSERT INTO devices(device_id,hostname,platform,
                secret_hash,enrolled_at,last_seen,agent_version)
                VALUES (?,?,?,?,?,?,?)""",
                (readonly.OWNER_VPS_ID,"bta","linux","a"*64,self.now,
                 self.now,"linux-0.4.1"))
            admin_plans.init(db)
            passkey_stepup.init(db)
            data={"device_id":readonly.OWNER_VPS_ID,"task_id":"read-only-123",
                  "operation":"git.status","target":"nexo-commander",
                  "description":"Verificar estado do Git","risk":"low",
                  "impact":"Somente consulta","validation":"Nenhuma alteração",
                  "executable":False}
            self.manifest=digest(data)
            db.execute("""INSERT INTO nexo_admin_plans
                (plan_id,device_id,task_id,operation,target,description,risk,
                impact,validation,manifest_sha256,created,expires)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (self.plan,readonly.OWNER_VPS_ID,"read-only-123",
                 "git.status","nexo-commander","Verificar estado do Git",
                 "low","Somente consulta","Nenhuma alteração",
                 self.manifest,self.now,self.now+900))
            pub_id=base64.urlsafe_b64encode(os.urandom(24)).rstrip(b"=").decode()
            db.execute("""INSERT INTO nexo_passkey_credentials
                (credential_id,public_key,sign_count,created)
                VALUES (?,?,?,?)""",(pub_id,b"dummy",0,self.now))

    def tearDown(self):
        self.key_patch.stop()
        self.flags.stop()
        readonly.ENABLED=self.previous_flag
        device_registry.DB=self.previous_db
        self.temp.cleanup()

    def broker_prepared(self):
        return {"challenge_id":self.challenge,
                "webauthn_challenge":self.challenge_b64,
                "expires":int(time.time())+80,"intent":"read_only_execution",
                "executable":False,"plan_id":self.plan,
                "operation":"git.status","target":"nexo-commander"}

    def begin(self,return_value=None):
        with patch.object(readonly,"queue_and_wait",return_value=(
             self.broker_prepared() if return_value is None else return_value)) as queue:
            result=asyncio.run(readonly.begin(self.session,self.plan))
            return result,queue

    def test_start_signed_plan_and_display_correct_readonly_scope(self):
        result,queue=self.begin()
        self.assertIn("challenge_id",result,result)
        self.assertFalse(result["executable"])
        self.assertEqual(result["plan"]["operation"],"git.status")
        self.assertEqual(queue.call_args.args[:3],
                         ("readonly_prepare","",readonly.OWNER_VPS_ID))
        attestation=queue.call_args.kwargs["envelope"]
        self.key.public_key().verify(
            base64.urlsafe_b64decode(attestation["signature"]+"=="),
            readonly.plan_signer._canonical(attestation["claims"]))
        self.assertEqual(attestation["claims"]["plan_manifest_sha256"],
                         self.manifest)

    def test_session_is_required_for_finish_and_once_only(self):
        started,_=self.begin()
        self.assertIn("challenge_id",started)
        reply={"state":"succeeded","executed":True,"modified":False,
               "operation":"git.status","target":"nexo-commander",
               "output":""}
        with patch.object(readonly,"queue_and_wait",return_value=reply) as queue:
            denied=asyncio.run(readonly.finish("b"*64,self.challenge,{"id":"abc"}))
            self.assertIn("error",denied)
            queue.assert_not_called()
            done=asyncio.run(readonly.finish(self.session,self.challenge,{"id":"abc"}))
            self.assertEqual(done["state"],"succeeded",done)
            self.assertFalse(done["modified"])
            self.assertEqual(queue.call_args.args[0],"readonly_complete")
            self.assertIn("envelope",queue.call_args.kwargs)
            self.assertIn("error",asyncio.run(readonly.finish(
                self.session,self.challenge,{"id":"abc"})))
            self.assertEqual(queue.call_count,1)
        with closing(device_registry.connection()) as db:
            saved=db.execute("""SELECT output,consumed,completed_at
                FROM nexo_readonly_web_ceremonies WHERE plan_id=?""",
                (self.plan,)).fetchone()
            self.assertEqual(saved[0],"")
            self.assertEqual(saved[1],1)
            self.assertIsNotNone(saved[2])

    def test_revocation_rechecked_before_broker_receives_assertion(self):
        started,_=self.begin()
        self.assertEqual(started["challenge_id"],self.challenge)
        with closing(device_registry.connection()) as db:
            db.execute("""UPDATE nexo_admin_plans SET state='cancelled'
                WHERE plan_id=?""",(self.plan,))
        with patch.object(readonly,"queue_and_wait") as queue:
            denied=asyncio.run(readonly.finish(self.session,self.challenge,
                                               {"id":"abc"}))
            self.assertIn("error",denied)
            queue.assert_not_called()

    def test_failure_reply_does_not_create_success_receipt(self):
        self.begin()
        with patch.object(readonly,"queue_and_wait",return_value={
                 "state":"succeeded","executed":True,"modified":True,
                 "operation":"git.status","target":"nexo-commander",
                 "output":""}):
            denied=asyncio.run(readonly.finish(
                self.session,self.challenge,{"id":"abc"}))
            self.assertIn("error",denied)
        with closing(device_registry.connection()) as db:
            self.assertEqual(readonly.completed(db),{})

    def _create_pending_receipt(self, *, result=None, device=None,
                               challenge=None):
        self.begin()
        job_id=str(uuid.uuid4())
        pending={"state":"pending_confirmation","job_id":job_id,
                 "executed":None}
        with patch.object(readonly,"queue_and_wait",return_value=pending):
            claimed=asyncio.run(readonly.finish(
                self.session,self.challenge,{"id":"dummy-owner-assertion"}))
            self.assertEqual(claimed["state"],"pending_confirmation")
            self.assertNotIn("job_id",claimed)  # Private queue reference.
        task={"operation":"readonly_complete","path":"",
              "challenge_id":challenge or self.challenge}
        with file_jobs.db_open() as db:
            db.execute("""INSERT INTO nexo_file_jobs(
                job_id,device_id,task,state,created,result)
                VALUES (?,?,?,?,?,?)""",
                (job_id,device or readonly.OWNER_VPS_ID,json.dumps(task),
                 "claimed" if result is None else "done",self.now,
                 json.dumps(result) if result is not None else None))
        return job_id

    def test_pending_receipt_can_be_recovered_once_after_late_completion(self):
        job_id=self._create_pending_receipt()
        self.assertEqual(readonly.status(self.session,self.challenge)["state"],
                         "pending_confirmation")
        self.assertIn("error",readonly.status("b"*64,self.challenge))
        valid={"state":"succeeded","executed":True,"modified":False,
               "operation":"git.status","target":"nexo-commander",
               "output":" M docs/readme.md"}
        with file_jobs.db_open() as db:
            db.execute("UPDATE nexo_file_jobs SET state='done',result=? "
                       "WHERE job_id=?",(json.dumps(valid),job_id))
        with patch.object(readonly,"queue_and_wait") as queue:
            final=readonly.status(self.session,self.challenge)
            self.assertEqual(final["state"],"succeeded")
            self.assertEqual(final["output"]," M docs/readme.md")
            self.assertTrue(readonly.status(self.session,self.challenge)["executed"])
            queue.assert_not_called()
        with closing(device_registry.connection()) as db:
            self.assertIsNotNone(db.execute("""SELECT completed_at
                FROM nexo_readonly_web_ceremonies WHERE challenge_id=?""",
                (self.challenge,)).fetchone()[0])

    def test_status_rejects_mismatched_job_even_if_response_says_success(self):
        valid={"state":"succeeded","executed":True,"modified":False,
               "operation":"git.status","target":"nexo-commander",
               "output":""}
        self._create_pending_receipt(result=valid,challenge=str(uuid.uuid4()))
        status=readonly.status(self.session,self.challenge)
        self.assertEqual(status["state"],"confirmation_unavailable")
        self.assertIsNone(status["executed"])
        self.assertIn("error",readonly.status(self.session,str(uuid.uuid4())))

    def test_status_does_not_claim_success_from_untrusted_result(self):
        invalid={"state":"succeeded","executed":True,"modified":True,
                 "operation":"git.status","target":"nexo-commander",
                 "output":""}
        self._create_pending_receipt(result=invalid)
        state=readonly.status(self.session,self.challenge)
        self.assertEqual(state["state"],"confirmation_unavailable")
        self.assertIsNone(state["executed"])

    def test_status_refusal_never_claims_an_execution(self):
        self._create_pending_receipt(result={"error":"Refused","executed":False})
        final=readonly.status(self.session,self.challenge)
        self.assertEqual(final["state"],"refused")
        self.assertIs(final["executed"],False)

    def test_old_ceremony_table_migrates_without_erasing_rows(self):
        with closing(device_registry.connection()) as db:
            db.execute("""CREATE TABLE nexo_readonly_web_ceremonies(
                challenge_id TEXT PRIMARY KEY,plan_id TEXT UNIQUE NOT NULL,
                session_hash TEXT NOT NULL,expires INTEGER NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0,completed_at INTEGER,
                output TEXT)""")
            db.execute("""INSERT INTO nexo_readonly_web_ceremonies(
                challenge_id,plan_id,session_hash,expires)
                VALUES (?,?,?,?)""",
                (self.challenge,self.plan,self.session,self.now+80))
            readonly.init(db)
            self.assertIn("pending_job_id",{row[1] for row in db.execute(
                "PRAGMA table_info(nexo_readonly_web_ceremonies)")})
            self.assertEqual(db.execute("""SELECT plan_id FROM
                nexo_readonly_web_ceremonies WHERE challenge_id=?""",
                (self.challenge,)).fetchone()[0],self.plan)

    def test_disabled_blocks_even_a_valid_plan(self):
        readonly.ENABLED=False
        with patch.object(readonly,"queue_and_wait") as queue:
            self.assertIn("error",asyncio.run(readonly.begin(
                self.session,self.plan)))
            queue.assert_not_called()
            self.assertIn("error",asyncio.run(readonly.finish(
                self.session,self.challenge,{"id":"abc"})))


if __name__=="__main__":
    unittest.main()
