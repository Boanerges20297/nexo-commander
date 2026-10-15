"""Real ECDSA/WebAuthn root-broker signature tests; no admin execution."""
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import nexo_owner_proof as owner
import nexo_maintenance_broker as broker


def make_credential(directory):
    private=ec.generate_private_key(ec.SECP256R1())
    public=private.public_key().public_numbers()
    cose=cbor2.dumps({
        1:2,3:-7,-1:1,-2:public.x.to_bytes(32,"big"),
        -3:public.y.to_bytes(32,"big")
    })
    cid=os.urandom(24)
    pin=Path(directory)/"owner-passkey.json"
    trusted={
        "version":1,
        "origin":owner.ORIGIN,
        "rp_id":owner.RP_ID,
        "credential_id":owner.encode64(cid),
        "credential_public_key":owner.encode64(cose),
        "sha256":hashlib.sha256(cid+b"\0"+cose).hexdigest(),
    }
    pin.write_text(json.dumps(trusted),encoding="utf-8")
    pin.chmod(0o600)
    return private,cid,pin


def sign_assertion(private,cid,challenge,*,rp_id=owner.RP_ID,
                   origin=owner.ORIGIN, count=1, verified=True):
    client_data=json.dumps({
        "type":"webauthn.get",
        "challenge":owner.encode64(challenge),
        "origin":origin,
        "crossOrigin":False,
    },separators=(",",":")).encode()
    flags=5 if verified else 1
    auth_data=hashlib.sha256(rp_id.encode()).digest()+bytes([flags])+count.to_bytes(4,"big")
    message=auth_data+hashlib.sha256(client_data).digest()
    signature=private.sign(message,ec.ECDSA(hashes.SHA256()))
    return {
        "id":owner.encode64(cid),
        "rawId":owner.encode64(cid),
        "type":"public-key",
        "response":{
            "authenticatorData":owner.encode64(auth_data),
            "clientDataJSON":owner.encode64(client_data),
            "signature":owner.encode64(signature),
            "userHandle":None,
        },
        "clientExtensionResults":{},
    }


class OwnerVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.private,self.cid,self.pin=make_credential(self.temp.name)
        self.challenge=os.urandom(32)

    def tearDown(self):
        self.temp.cleanup()

    def verify(self,response,challenge=None,count=0):
        return owner.verify_assertion(
            response=response,
            challenge=self.challenge if challenge is None else challenge,
            trusted_path=self.pin,
            expected_uid=os.geteuid(),sign_count=count)

    def test_real_signature_user_verified(self):
        signed=sign_assertion(self.private,self.cid,self.challenge,count=5)
        verified=self.verify(signed)
        self.assertTrue(verified["verified"])
        self.assertEqual(verified["sign_count"],5)
        self.assertEqual(len(verified["credential_sha256"]),64)

    def test_wrong_challenge_is_rejected(self):
        signed=sign_assertion(self.private,self.cid,os.urandom(32))
        with self.assertRaises(Exception):
            self.verify(signed)

    def test_cross_origin_is_rejected(self):
        signed=sign_assertion(self.private,self.cid,self.challenge,
                              origin="https://attacker.example")
        with self.assertRaises(Exception):
            self.verify(signed)

    def test_wrong_rp_is_rejected(self):
        signed=sign_assertion(self.private,self.cid,self.challenge,
                              rp_id="attacker.example")
        with self.assertRaises(Exception):
            self.verify(signed)

    def test_no_user_verification_is_rejected(self):
        signed=sign_assertion(self.private,self.cid,self.challenge,verified=False)
        with self.assertRaises(Exception):
            self.verify(signed)

    def test_other_private_key_cannot_sign(self):
        attacker=ec.generate_private_key(ec.SECP256R1())
        signed=sign_assertion(attacker,self.cid,self.challenge)
        with self.assertRaises(Exception):
            self.verify(signed)

    def test_other_credential_id_rejected_before_crypto(self):
        signed=sign_assertion(self.private,os.urandom(24),self.challenge)
        with self.assertRaises(PermissionError):
            self.verify(signed)

    def test_reused_counter_rejected(self):
        signed=sign_assertion(self.private,self.cid,self.challenge,count=5)
        with self.assertRaises(Exception):
            self.verify(signed,count=5)

    def test_counter_zero_from_synced_passkeys_allowed(self):
        signed=sign_assertion(self.private,self.cid,self.challenge,count=0)
        verified=self.verify(signed,count=0)
        self.assertEqual(verified["sign_count"],0)

    def test_pinned_record_must_be_private(self):
        self.pin.chmod(0o644)
        signed=sign_assertion(self.private,self.cid,self.challenge)
        with self.assertRaises(PermissionError):
            self.verify(signed)

    def test_pinned_record_symlink_refused(self):
        alternate=self.pin.with_suffix(".link")
        alternate.symlink_to(self.pin)
        signed=sign_assertion(self.private,self.cid,self.challenge)
        with self.assertRaises(PermissionError):
            owner.verify_assertion(response=signed,challenge=self.challenge,
                trusted_path=alternate,expected_uid=os.geteuid())

    def test_pinned_fingerprint_tamper_refused(self):
        record=json.loads(self.pin.read_text())
        record["sha256"]="0"*64
        self.pin.write_text(json.dumps(record))
        signed=sign_assertion(self.private,self.cid,self.challenge)
        with self.assertRaises(ValueError):
            self.verify(signed)


class BrokerSignatureTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.private,self.cid,self.pin=make_credential(self.temp.name)
        self.db=sqlite3.connect(str(Path(self.temp.name)/"audit.sqlite3"),
                                isolation_level=None)
        broker.init(self.db)
        self.plan=str(uuid.uuid4())
        self.device=str(uuid.uuid4())

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def new_plan(self,*,operation="git.fetch",target="nexo-commander",now=None):
        return broker.prepare(self.db,plan_id=str(uuid.uuid4()),device_id=self.device,
            operation=operation,target=target,
            now=int(time.time()) if now is None else now)

    def prove(self,info,response,now=None):
        return broker.prove_owner_signature(self.db,info["challenge_id"],
            response,now=now,trusted_path=self.pin,expected_uid=os.geteuid())

    def test_real_signature_is_verified_independently_without_executing(self):
        now=int(time.time())
        plan=self.new_plan(now=now)
        self.assertFalse(plan["executable"])
        assertion=sign_assertion(self.private,self.cid,
             owner.decode64(plan["webauthn_challenge"]),count=1)
        result=self.prove(plan,assertion,now=now+1)
        self.assertEqual(result["state"],"signature_verified_preview_only")
        self.assertTrue(result["signature_valid"])
        self.assertFalse(result["executable"])
        with self.assertRaises(PermissionError):
            broker.execute(plan["challenge_id"])
        self.assertIn("error",self.prove(plan,assertion,now=now+2))

    def test_changed_target_and_plan_cannot_reuse_signed_assertion(self):
        now=int(time.time())
        original=self.new_plan(now=now)
        other=self.new_plan(target="nexo-gateway",
                            operation="docker.restart",now=now)
        assertion=sign_assertion(self.private,self.cid,
             owner.decode64(original["webauthn_challenge"]))
        self.assertIn("error",self.prove(other,assertion,now=now+1))
        self.assertEqual(broker.inspect(self.db,other["challenge_id"],now+2)["state"],
                         "denied")
        self.assertTrue(self.prove(original,assertion,now=now+1)["signature_valid"])

    def test_invalid_assertion_consumes_challenge(self):
        now=int(time.time())
        plan=self.new_plan(now=now)
        invalid=sign_assertion(self.private,self.cid,os.urandom(32))
        result=self.prove(plan,invalid,now=now+1)
        self.assertIn("error",result)
        valid=sign_assertion(self.private,self.cid,
              owner.decode64(plan["webauthn_challenge"]))
        self.assertIn("error",self.prove(plan,valid,now=now+2))

    def test_expired_challenge_cannot_be_verified(self):
        now=int(time.time())
        plan=self.new_plan(now=now-100)
        signed=sign_assertion(self.private,self.cid,
             owner.decode64(plan["webauthn_challenge"]))
        result=self.prove(plan,signed,now=now)
        self.assertIn("error",result)
        self.assertEqual(broker.inspect(self.db,plan["challenge_id"],now)["state"],
                         "expired")

    def test_replay_old_counter_between_independent_challenges(self):
        now=int(time.time())
        first=self.new_plan(now=now)
        signed=sign_assertion(self.private,self.cid,
             owner.decode64(first["webauthn_challenge"]),count=6)
        self.assertTrue(self.prove(first,signed,now=now+1)["signature_valid"])
        second=self.new_plan(now=now)
        signed2=sign_assertion(self.private,self.cid,
             owner.decode64(second["webauthn_challenge"]),count=6)
        self.assertIn("error",self.prove(second,signed2,now=now+1))

    def test_no_boolean_approval_or_execute_socket_action(self):
        one,two=socket.socketpair()
        try:
            two.sendall(json.dumps({"action":"approve","owner_verified":True,
              "challenge_id":str(uuid.uuid4())}).encode())
            two.shutdown(socket.SHUT_WR)
            with patch.object(broker,"peer_uid",return_value=999):
                answer=broker.handle(one,999,self.db)
            self.assertIn("error",answer)
        finally:
            one.close()
            two.close()


if __name__=="__main__":
    unittest.main()
