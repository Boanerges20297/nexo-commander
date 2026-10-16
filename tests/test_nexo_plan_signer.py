"""Gateway -> Ed25519 plan origin verifier, using a throwaway key/database.

No production signing key, no broker socket, no privileged executor.
"""
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))
sys.path.insert(0,str(ROOT/"scripts"))
import admin_plans
import device_registry
import nexo_plan_signer as signer
import nexo_plan_origin as origin


class GatewayPlanIssuerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.directory=Path(self.temp.name)
        self.previous_db=device_registry.DB
        device_registry.DB=self.directory/"gateway.sqlite3"
        self.env=patch.dict(os.environ,{signer.ENABLE_FLAG:"yes"})
        self.env.start()
        self.inventory=patch.object(admin_plans,"list_devices",return_value=[
            {"id":signer.OWNER_VPS_ID,"name":"bta",
             "platform":"Linux","status":"online"}])
        self.inventory.start()
        self.key=Ed25519PrivateKey.generate()
        self.secret=self.directory/"gateway-signing-key"
        self.secret.write_bytes(self.key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption()))
        self.secret.chmod(0o600)
        self.pub=self.key.public_key()
        self.data=admin_plans.request_plan(
            device_id=signer.OWNER_VPS_ID,
            task_id="nexo-readonly-001",
            operation="git.status",target="nexo-commander",
            description="Consultar estado do Git, somente leitura")
        assert "plan_id" in self.data,self.data

    def tearDown(self):
        self.inventory.stop()
        self.env.stop()
        device_registry.DB=self.previous_db
        self.temp.cleanup()

    def issue(self,**kwargs):
        with device_registry.connection() as db:
            return signer.sign_existing_plan(
                db,self.data["plan_id"],key_path=self.secret,**kwargs)

    def test_real_signed_database_plan_round_trip_is_origin_only(self):
        envelope=self.issue()
        self.assertIn("signature",envelope,envelope)
        verified=origin.verify_origin(envelope,trusted_key=self.pub)
        self.assertTrue(verified["origin_verified"])
        self.assertIs(verified["executable"],False)
        self.assertEqual(verified["manifest_sha256"],
                         self.data["manifest_sha256"])
        self.assertEqual(verified["device_id"],origin.OWNER_VPS_ID)
        self.assertEqual(verified["operation"],"git.status")
        self.assertLessEqual(envelope["claims"]["expires_at"]-
                             envelope["claims"]["issued_at"],90)
        self.assertLessEqual(len(origin.canonical(envelope)),origin.MAX_WIRE)

    def test_disabled_flag_rejects_new_plan_and_signing(self):
        with patch.dict(os.environ,{signer.ENABLE_FLAG:"no"}):
            other=admin_plans.request_plan(
                device_id=signer.OWNER_VPS_ID,
                task_id="another-readonly",
                operation="git.status",target="nexo-commander",
                description="Status sem permissão")
            self.assertIn("error",other)
            self.assertIn("error",self.issue())
        self.assertNotIn("signature",other)

    def test_database_modification_blocks_issuer(self):
        for column,bad in (("description","Maliciously changed"),
                           ("risk","high"),
                           ("impact","Other action"),
                           ("manifest_sha256","f"*64)):
            with device_registry.connection() as db:
                original=db.execute(
                    "SELECT "+column+" FROM nexo_admin_plans WHERE plan_id=?",
                    (self.data["plan_id"],)).fetchone()[0]
                db.execute("UPDATE nexo_admin_plans SET "+column+"=? WHERE plan_id=?",
                           (bad,self.data["plan_id"]))
            self.assertIn("error",self.issue(),column)
            with device_registry.connection() as db:
                db.execute("UPDATE nexo_admin_plans SET "+column+"=? WHERE plan_id=?",
                           (original,self.data["plan_id"]))

    def test_expiry_change_and_state_denied(self):
        with device_registry.connection() as db:
            db.execute("UPDATE nexo_admin_plans SET state='cancelled' WHERE plan_id=?",
                       (self.data["plan_id"],))
        self.assertIn("error",self.issue())
        with device_registry.connection() as db:
            db.execute("UPDATE nexo_admin_plans SET state='preview_only', expires=? WHERE plan_id=?",
                       (int(time.time())-1,self.data["plan_id"]))
        self.assertIn("error",self.issue())

    def test_untrusted_signer_and_tampered_claims_rejected(self):
        envelope=self.issue()
        for key,value in (("operation","git.fetch"),
                          ("device_id",str(uuid.uuid4())),
                          ("plan_manifest_sha256","f"*64),
                          ("task_id","rogue-task")):
            bad={"claims":dict(envelope["claims"],**{key:value}),
                 "signature":envelope["signature"]}
            with self.assertRaises(Exception,msg=key):
                origin.verify_origin(bad,trusted_key=self.pub)
        with self.assertRaises(Exception):
            origin.verify_origin(
                envelope,trusted_key=Ed25519PrivateKey.generate().public_key())

    def test_key_permissions_and_symlinks_rejected(self):
        self.secret.chmod(0o644)
        self.assertIn("error",self.issue())
        self.secret.chmod(0o600)
        symlink=self.directory/"signer-link"
        symlink.symlink_to(self.secret)
        with device_registry.connection() as db:
            self.assertIn("error",signer.sign_existing_plan(db,
                 self.data["plan_id"],key_path=symlink))

    def test_plan_issued_again_requires_fresh_nonce(self):
        first=self.issue()
        second=self.issue()
        self.assertNotEqual(first["claims"]["nonce"],second["claims"]["nonce"])
        self.assertNotEqual(first["signature"],second["signature"])
        self.assertTrue(origin.verify_origin(first,trusted_key=self.pub)["origin_verified"])
        self.assertTrue(origin.verify_origin(second,trusted_key=self.pub)["origin_verified"])

    def test_signing_never_exposes_private_key(self):
        envelope=self.issue()
        self.assertNotIn("private_key",str(envelope))
        self.assertNotIn("key_path",str(envelope))
        with self.assertRaises(PermissionError):
            admin_plans.execute_plan(self.data["plan_id"])


if __name__=="__main__":
    unittest.main()
