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
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"gateway"))
import admin_plans
import device_registry
import nexo_maintenance_broker as broker
import nexo_plan_signer as signer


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
        left,right=socket.socketpair()
        try:
            right.sendall(json.dumps({
                "action":"verify_plan_origin","envelope":envelope}).encode())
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

    def test_missing_trusted_issuer_refuses(self):
        _,envelope=self.emit()
        self.public.unlink()
        result=self.query(envelope)
        self.assertFalse(result["origin_verified"])
        self.assertFalse(result["executable"])
        self.assertIn("error",result)


if __name__=="__main__":
    unittest.main()
