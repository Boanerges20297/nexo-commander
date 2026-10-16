"""Ephemeral Ed25519 trust tests; NEVER use owner's live passkey or keys."""
import base64
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import nexo_plan_origin as plan


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class OriginContractTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.folder=Path(self.temp.name)
        self.private=Ed25519PrivateKey.generate()
        self.keyfile=self.folder/"gateway-issuer-public.ed25519"
        self.keyfile.write_bytes(self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw))
        self.keyfile.chmod(0o600)
        self.now=int(time.time())
        self.claims={
          "purpose":plan.PURPOSE,
          "issuer":plan.ISSUER,
          "plan_id":str(uuid.uuid4()),
          "task_id":"test-readonly-approval",
          "device_id":plan.OWNER_VPS_ID,
          "operation":"git.status",
          "target":"nexo-commander",
          "issued_at":self.now,
          "expires_at":self.now+90,
          "nonce":encode(os.urandom(32)),
          "description_sha256":hashlib.sha256(b"readonly status").hexdigest(),
          "plan_manifest_sha256":hashlib.sha256(b"plan manifest").hexdigest(),
        }

    def tearDown(self):
        self.temp.cleanup()

    def signed(self, claims=None, private=None):
        claims=self.claims if claims is None else claims
        signer=self.private if private is None else private
        return {"claims":claims,
                "signature":encode(signer.sign(plan.canonical(claims)))}

    def verify(self, envelope=None, now=None):
        return plan.verify_origin(self.signed() if envelope is None else envelope,
                                  trusted_key=self.keyfile,now=self.now if now is None else now)

    def test_legitimate_plan_origin_is_verified_without_authorizing_execution(self):
        checked=self.verify()
        self.assertTrue(checked["origin_verified"])
        self.assertIs(checked["executable"],False)
        self.assertEqual(checked["plan_id"],self.claims["plan_id"])
        self.assertEqual(checked["device_id"],plan.OWNER_VPS_ID)
        self.assertEqual(checked["operation"],"git.status")
        self.assertEqual(len(checked["manifest_sha256"]),64)

    def test_tampering_signature_scope_or_device_is_rejected(self):
        for field,bad in (("plan_id",str(uuid.uuid4())),
                          ("device_id",str(uuid.uuid4())),
                          ("operation","git.fetch"),
                          ("target","nexo-other"),
                          ("description_sha256","f"*64),
                          ("plan_manifest_sha256","e"*64)):
            att=self.signed()
            att["claims"]=dict(att["claims"],**{field:bad})
            with self.assertRaises(Exception,msg=field):
                self.verify(att)

    def test_unsupported_issuer_preview_and_extra_claims_fail(self):
        for field,bad in (("purpose","NEXO privileged maintenance preview v1"),
                          ("issuer","rogue"),("issued_at",True),
                          ("expires_at",self.now+91),("nonce",encode(b"short"))):
            claims=dict(self.claims,**{field:bad})
            with self.assertRaises(Exception,msg=field):
                self.verify(self.signed(claims))
        extra=dict(self.claims,executable=True)
        with self.assertRaises(ValueError):
            self.verify(self.signed(extra))

    def test_time_window_expiry_and_future_dating_fail(self):
        with self.assertRaises(PermissionError):
            self.verify(now=self.now+90)
        claims=dict(self.claims,issued_at=self.now+20,expires_at=self.now+90)
        with self.assertRaises(PermissionError):
            self.verify(self.signed(claims),now=self.now)

    def test_other_signer_cannot_approve_plan(self):
        with self.assertRaises(Exception):
            self.verify(self.signed(private=Ed25519PrivateKey.generate()))

    def test_key_permissions_symlink_and_length_protected(self):
        self.keyfile.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.verify()
        self.keyfile.chmod(0o600)
        link=self.folder/"link.ed25519"
        link.symlink_to(self.keyfile)
        with self.assertRaises(PermissionError):
            plan.verify_origin(self.signed(),trusted_key=link,now=self.now)
        self.keyfile.write_bytes(b"x"*31)
        with self.assertRaises(PermissionError):
            self.verify()

    def test_bad_wire_shape_and_keys_fail_closed(self):
        for value in ("no",{},[],{"claims":self.claims},
                      {"claims":self.claims,"signature":"x"*5000}):
            with self.assertRaises(Exception):
                self.verify(value)


if __name__=="__main__":
    unittest.main()
