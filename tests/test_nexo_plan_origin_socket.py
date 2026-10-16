"""Gateway SQLite -> signed plan -> isolated broker socket origin verification.

No production signing credentials, no real admin operations, no execution.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch, Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"gateway"))
import admin_plans
import device_registry
import nexo_maintenance_broker as broker
import nexo_plan_signer as signer
import nexo_readonly_exec as readonly
import nexo_owner_proof as owner
from test_nexo_owner_proof import make_credential, sign_assertion


class SignedPlanSocketTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.directory=Path(self.temp.name)
        self.previous_db=device_registry.DB
        device_registry.DB=self.directory/"gateway.sqlite3"
        self.flags=patch.dict(os.environ,{signer.ENABLE_FLAG:"yes",
                                         "NEXO_READONLY_EXEC_ENABLED":"yes"})
        self.flags.start()
        self.online=patch.object(admin_plans,"list_devices",return_value=[
            {"id":signer.OWNER_VPS_ID,"name":"bta",
             "platform":"Linux","status":"online"}])
        self.online.start()
        key=Ed25519PrivateKey.generate()
        self.private=self.directory/"plan-signing.key"
        self.private.write_bytes(key.private_bytes(
            serialization.Encoding.Raw,serialization.PrivateFormat.Raw,
            serialization.NoEncryption()))
        self.private.chmod(0o600)
        self.public=self.directory/"plan-origin.pub"
        self.public.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        self.public.chmod(0o600)
        self.broker_db=sqlite3.connect(str(self.directory/"broker.sqlite"),
                                       isolation_level=None)
        broker.init(self.broker_db)

    def tearDown(self):
        self.broker_db.close()
        self.online.stop()
        self.flags.stop()
        device_registry.DB=self.previous_db
        self.temp.cleanup()

    def emit(self):
        created=admin_plans.request_plan(
            device_id=signer.OWNER_VPS_ID,
            task_id="readonly-e2e-001",operation="git.status",
            target="nexo-commander",description="Read-only local status")
        self.assertIn("plan_id",created)
        with closing(device_registry.connection()) as db:
            envelope=signer.sign_existing_plan(
                db,created["plan_id"],key_path=self.private)
        self.assertIn("signature",envelope)
        return created,envelope

    def query(self,envelope):
        return self.send({"action":"verify_plan_origin","envelope":envelope})

    def send(self,payload):
        left,right=socket.socketpair()
        try:
            right.sendall(json.dumps(payload).encode())
            right.shutdown(socket.SHUT_WR)
            with patch.object(broker,"peer_uid",return_value=999), patch.object(
                    broker,"GATEWAY_ORIGIN_PUBLIC_KEY",self.public):
                return broker.handle(left,999,self.broker_db)
        finally:
            left.close()
            right.close()

    def test_signed_database_record_crosses_socket_without_authority(self):
        created,envelope=self.emit()
        result=self.query(envelope)
        self.assertTrue(result["origin_verified"])
        self.assertFalse(result["executable"])
        self.assertEqual(result["manifest_sha256"],
                         created["manifest_sha256"])
        self.assertEqual(result["plan_id"],created["plan_id"])
        self.assertIsNone(self.broker_db.execute(
            "SELECT name FROM sqlite_master WHERE name='nexo_readonly_exec'"
        ).fetchone())

    def test_false_or_altered_plan_refused_by_broker(self):
        _,envelope=self.emit()
        alterations=[
            ("target","another-repo"),("operation","docker.restart"),
            ("device_id",str(uuid.uuid4())),
            ("plan_manifest_sha256","0"*64)]
        for field,wrong in alterations:
            forged={"claims":dict(envelope["claims"],**{field:wrong}),
                    "signature":envelope["signature"]}
            self.assertIn("error",self.query(forged))

    def test_revoked_gateway_plan_cannot_receive_fresh_execution_lease(self):
        created,initial=self.emit()
        candidate=readonly.prepare(
            self.broker_db,plan_id=created["plan_id"],
            device_id=signer.OWNER_VPS_ID,operation="git.status",
            target="nexo-commander",origin_envelope=initial,
            trusted_plan_key=self.public)
        self.assertEqual(candidate["intent"],"read_only_execution")
        with closing(device_registry.connection()) as db:
            db.execute("""UPDATE nexo_admin_plans SET state='cancelled'
                WHERE plan_id=?""",(created["plan_id"],))
            denied=signer.sign_existing_plan(
                db,created["plan_id"],key_path=self.private)
        self.assertIn("error",denied)
        verifier=Mock()
        runner=Mock()
        result=readonly.complete(
            self.broker_db,candidate["challenge_id"],
            {"id":"not-a-valid-webauthn-response"},
            origin_envelope=denied,trusted_plan_key=self.public,
            verifier=verifier,runner=runner)
        self.assertIn("error",result)
        self.assertIs(result["executed"],False)
        verifier.assert_not_called()
        runner.assert_not_called()

    def test_root_broker_uses_real_owner_ecdsa_after_fresh_origin(self):
        created,first=self.emit()
        prepared=self.send({"action":"readonly_prepare","envelope":first})
        self.assertEqual(prepared.get("intent"),"read_only_execution",prepared)
        self.assertFalse(prepared["executable"])
        challenge=owner.decode64(prepared["webauthn_challenge"])
        private,credential_id,pin=make_credential(self.temp.name)
        assertion=sign_assertion(private,credential_id,challenge,count=4)
        with closing(device_registry.connection()) as db:
            fresh=signer.sign_existing_plan(
                db,created["plan_id"],key_path=self.private)
        self.assertIn("signature",fresh)
        actual=readonly.complete
        runner=Mock(return_value="")
        def verified_once(db,challenge_id,response,**kwargs):
            return actual(db,challenge_id,response,
                trusted_path=pin,expected_uid=os.geteuid(),
                runner=runner,**kwargs)
        message={"action":"readonly_complete",
                 "challenge_id":prepared["challenge_id"],
                 "response":assertion,"envelope":fresh}
        with patch.object(broker.readonly_exec,"complete",
                          side_effect=verified_once):
            result=self.send(message)
            self.assertEqual(result.get("state"),"succeeded",result)
            self.assertTrue(result["executed"])
            self.assertFalse(result["modified"])
            self.assertEqual(result["operation"],"git.status")
            self.assertEqual(runner.call_count,1)
            self.assertIn("error",self.send(message))
            self.assertEqual(runner.call_count,1)

    def test_gateway_revocation_blocks_root_rpc_completion(self):
        created,first=self.emit()
        prepared=self.send({"action":"readonly_prepare","envelope":first})
        self.assertIn("challenge_id",prepared,prepared)
        with closing(device_registry.connection()) as db:
            db.execute("UPDATE nexo_admin_plans SET state='cancelled' "
                       "WHERE plan_id=?",(created["plan_id"],))
            revoked=signer.sign_existing_plan(
                db,created["plan_id"],key_path=self.private)
        self.assertIn("error",revoked)
        result=self.send({"action":"readonly_complete",
                          "challenge_id":prepared["challenge_id"],
                          "response":{"id":"ignored"},"envelope":revoked})
        self.assertIn("error",result)
        self.assertFalse(result.get("executed",False))
        self.assertEqual(self.broker_db.execute(
            "SELECT state FROM nexo_readonly_exec "
            "WHERE challenge_id=?",(prepared["challenge_id"],)).fetchone()[0],
            "prepared")

    def test_missing_trusted_issuer_refuses(self):
        _,envelope=self.emit()
        self.public.unlink()
        result=self.query(envelope)
        self.assertFalse(result["origin_verified"])
        self.assertFalse(result["executable"])
        self.assertIn("error",result)


if __name__=="__main__":
    unittest.main()
