"""Real disposable WebAuthn signatures for the new execution purpose."""
from pathlib import Path
from unittest.mock import Mock, patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import os
import base64
import hashlib
import secrets
import sqlite3
import sys
import tempfile
import time
import unittest
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))

import nexo_maintenance_broker as broker
import nexo_owner_proof as owner
import nexo_readonly_exec as readonly
import nexo_plan_origin as origin
from test_nexo_owner_proof import make_credential, sign_assertion


class ExecutionRealCryptography(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.private,self.cid,self.pin=make_credential(self.tmp.name)
        self.db=sqlite3.connect(str(Path(self.tmp.name)/"state.sqlite3"),
                                isolation_level=None)
        broker.init(self.db)
        self.device=readonly.OWNER_VPS_ID
        self.gateway_private=Ed25519PrivateKey.generate()
        self.gateway_public=self.gateway_private.public_key()
        self.env=patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"yes"})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.db.close()
        self.tmp.cleanup()

    def signed_origin(self,plan_id):
        enc=lambda raw:base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        now=int(time.time())
        claims={"purpose":origin.PURPOSE,"issuer":origin.ISSUER,
                "plan_id":plan_id,"task_id":"readonly-auth-test",
                "device_id":self.device,"operation":"git.status",
                "target":"nexo-commander","issued_at":now,
                "expires_at":now+90,"nonce":enc(secrets.token_bytes(32)),
                "description_sha256":hashlib.sha256(b"readonly").hexdigest(),
                "plan_manifest_sha256":"a"*64}
        return {"claims":claims,"signature":enc(
            self.gateway_private.sign(origin.canonical(claims)))}

    def prepare(self):
        plan_id=str(uuid.uuid4())
        return readonly.prepare(self.db,plan_id=plan_id,
           device_id=self.device,operation="git.status",
           target="nexo-commander",origin_envelope=self.signed_origin(plan_id),
           trusted_plan_key=self.gateway_public)

    def execute(self,plan,signed,runner):
        return readonly.complete(self.db,plan["challenge_id"],signed,
              trusted_path=self.pin,expected_uid=os.geteuid(),runner=runner,
              origin_envelope=self.signed_origin(plan["plan_id"]),
              trusted_plan_key=self.gateway_public)

    def test_real_ecdsa_user_verified_once_and_counter_shared(self):
        plan=self.prepare()
        signed=sign_assertion(self.private,self.cid,
            owner.decode64(plan["webauthn_challenge"]),count=7)
        runner=Mock(return_value="")
        result=self.execute(plan,signed,runner)
        self.assertEqual(result["state"],"succeeded")
        self.assertFalse(result["modified"])
        self.assertEqual(runner.call_count,1)
        stored=self.db.execute("SELECT credential_sha256,sign_count FROM "
                               "nexo_maintenance_owner_counter WHERE id=1").fetchone()
        self.assertEqual(stored[1],7)
        self.assertEqual(len(stored[0]),64)
        self.assertIn("error",self.execute(plan,signed,runner))
        self.assertEqual(runner.call_count,1)

    def test_preview_signed_challenge_never_authorizes_readonly_execution(self):
        prior=broker.prepare(self.db,plan_id=str(uuid.uuid4()),
             device_id=self.device,operation="git.fetch",
             target="nexo-commander")
        signed_preview=sign_assertion(self.private,self.cid,
              owner.decode64(prior["webauthn_challenge"]),count=10)
        executable=self.prepare()
        runner=Mock(return_value="never")
        result=self.execute(executable,signed_preview,runner)
        self.assertIn("error",result)
        runner.assert_not_called()
        self.assertEqual(self.db.execute(
            "SELECT state FROM nexo_readonly_exec").fetchone()[0],"denied")


if __name__=="__main__":
    unittest.main()
