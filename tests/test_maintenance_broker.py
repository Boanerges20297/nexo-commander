"""Fail-closed maintenance broker security tests (no privileged action allowed)."""
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
import json
import socket
import sqlite3
import sys
import tempfile
import unittest
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import nexo_maintenance_broker as broker


@contextmanager
def sockets():
    a,b=socket.socketpair()
    try:
        yield a,b
    finally:
        a.close()
        b.close()


class MaintenanceProtocolTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.db=sqlite3.connect(str(Path(self.temp.name)/"broker.sqlite3"),
                                isolation_level=None)
        broker.init(self.db)
        self.device=broker.readonly_exec.OWNER_VPS_ID
        self.plan=str(uuid.uuid4())

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def prepare(self,**updates):
        args={"plan_id":self.plan,"device_id":self.device,
              "operation":"docker.restart","target":"nexo-gateway","now":1000}
        args.update(updates)
        return broker.prepare(self.db,**args)

    def test_prepare_binds_exact_resource_and_does_not_execute(self):
        value=self.prepare()
        self.assertEqual(value["state"],"preview_only")
        self.assertFalse(value["executable"])
        self.assertEqual(value["target"],"nexo-gateway")
        self.assertEqual(value["expires"],1090)
        self.assertEqual(len(value["manifest_sha256"]),64)
        row=self.db.execute("SELECT state FROM nexo_maintenance_challenge").fetchone()
        self.assertEqual(row,("preview_only",))
        # The broker cannot produce or queue a restart.
        with self.assertRaises(PermissionError):
            broker.execute(value["challenge_id"])

    def test_replay_denied_for_same_plan_even_after_expiry(self):
        first=self.prepare()
        self.assertNotIn("error",first)
        self.assertIn("error",self.prepare(now=2000))
        self.assertEqual(broker.inspect(self.db,first["challenge_id"],now=1100)["state"],
                         "expired")

    def test_cancel_is_one_time_and_no_authorization(self):
        first=self.prepare()
        self.assertTrue(broker.cancel(self.db,first["challenge_id"])["cancelled"])
        self.assertFalse(broker.cancel(self.db,first["challenge_id"])["cancelled"])
        self.assertEqual(broker.inspect(self.db,first["challenge_id"],1001)["state"],
                         "cancelled")
        self.assertIn("error",self.prepare())

    def test_mutations_and_unscoped_resources_never_prepare(self):
        invalid=[("docker.restart","somos-enigma"),
                 ("docker.exec","nexo-gateway"),
                 ("docker.rm","nexo-agent-hub"),
                 ("docker.restart","nexo-gateway; touch /tmp/z"),
                 ("systemd.restart","sshd.service"),
                 ("git.reset","nexo-commander")]
        for operation,target in invalid:
            self.assertIn("error",self.prepare(
                plan_id=str(uuid.uuid4()),operation=operation,target=target))
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_maintenance_challenge").fetchone()[0],0)

    def test_bad_schema_or_invalid_uuid_denied(self):
        for value in (None,{},[],True,"not-uuid"):
            self.assertIn("error",self.prepare(plan_id=value))
        for operation,target in (([], "nexo-gateway"),
                                 ("docker.restart", []),
                                 (None,"nexo-gateway")):
            self.assertIn("error",self.prepare(
                plan_id=str(uuid.uuid4()),operation=operation,target=target))

    def test_plan_nonce_never_serves_as_authorization(self):
        first=self.prepare()
        self.assertNotIn("nonce",first)
        self.assertFalse(first["executable"])
        with self.assertRaises(PermissionError):
            broker.execute(plan_id=self.plan,manifest=first["manifest_sha256"],
                           second_factor="123456")

    def test_unauthorized_peer_denied_before_reading_request(self):
        with sockets() as (left,right):
            right.sendall(b'{"action":"prepare"}')
            right.shutdown(socket.SHUT_WR)
            with patch.object(broker,"peer_uid",return_value=777):
                out=broker.handle(left,999,self.db)
            self.assertIn("error",out)
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_maintenance_challenge").fetchone()[0],0)

    def _request(self,payload,uid=999):
        with sockets() as (left,right):
            right.sendall(payload)
            right.shutdown(socket.SHUT_WR)
            with patch.object(broker,"peer_uid",return_value=uid):
                return broker.handle(left,999,self.db)

    def test_local_peer_can_only_create_preview(self):
        data={"action":"prepare","plan_id":self.plan,"device_id":self.device,
              "operation":"docker.restart","target":"nexo-gateway"}
        result=self._request(json.dumps(data).encode())
        self.assertEqual(result["state"],"preview_only")
        self.assertFalse(result["executable"])
        self.assertEqual(self._request(json.dumps({
            "action":"execute","challenge_id":result["challenge_id"]}).encode()),
            {"error":"No authorization or execution method exists"})

    def test_forged_approval_and_extra_fields_are_rejected(self):
        data={"action":"prepare","plan_id":self.plan,"device_id":self.device,
              "operation":"docker.restart","target":"nexo-gateway",
              "owner_approved":True}
        self.assertIn("error",self._request(json.dumps(data).encode()))
        for action in ("approve","authorize","execute","set_root","restart"):
            self.assertIn("error",self._request(json.dumps({
                "action":action,"challenge_id":str(uuid.uuid4())}).encode()))
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_maintenance_challenge").fetchone()[0],0)

    def test_truncated_and_large_requests_refused(self):
        self.assertIn("error",self._request(b"{"))
        self.assertIn("error",self._request(b"x"*2201))
        self.assertIn("error",self._request(b"[]"))

    def test_catalog_remains_read_only_protocol(self):
        for operation,target in broker.CATALOG:
            response=self.prepare(plan_id=str(uuid.uuid4()),
                                  operation=operation,target=target)
            self.assertEqual(response["state"],"preview_only")
            self.assertFalse(response["executable"])


    def test_gateway_signed_plan_origin_is_verifiable_but_never_executable(self):
        import base64
        import hashlib
        import os
        import time
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization

        key=Ed25519PrivateKey.generate()
        pub=Path(self.temp.name)/"gateway-origin.pub"
        pub.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        pub.chmod(0o600)
        now=int(time.time())
        b64=lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        claims={
            "purpose":broker.plan_origin.PURPOSE,"issuer":broker.plan_origin.ISSUER,
            "plan_id":self.plan,"task_id":"readonly-test-001",
            "device_id":self.device,"operation":"git.status",
            "target":"nexo-commander","issued_at":now,"expires_at":now+70,
            "nonce":b64(os.urandom(32)),
            "description_sha256":hashlib.sha256(b"read-only").hexdigest(),
            "plan_manifest_sha256":hashlib.sha256(b"manifest").hexdigest()}
        envelope={"claims":claims,
                  "signature":b64(key.sign(broker.plan_origin.canonical(claims)))}
        request={"action":"verify_plan_origin","envelope":envelope}
        with patch.object(broker,"GATEWAY_ORIGIN_PUBLIC_KEY",pub), patch.dict(
                "os.environ",{"NEXO_READONLY_EXEC_ENABLED":"yes"}):
            valid=self._request(json.dumps(request).encode())
            self.assertTrue(valid["origin_verified"])
            self.assertIs(valid["executable"],False)
            self.assertEqual(valid["manifest_sha256"],claims["plan_manifest_sha256"])
            # Origin proof never enables the separately disabled execution RPC.
            refused=self._request(json.dumps({
                "action":"readonly_prepare","plan_id":self.plan,
                "device_id":self.device,"operation":"git.status",
                "target":"nexo-commander"}).encode())
            self.assertIs(refused["executed"],False)
            self.assertIn("error",refused)
            forged=dict(request,envelope={"claims":dict(claims,operation="git.fetch"),
                                          "signature":envelope["signature"]})
            self.assertIn("error",self._request(json.dumps(forged).encode()))
            other=dict(request,envelope={"claims":dict(claims,plan_id=str(uuid.uuid4())),
                                         "signature":envelope["signature"]})
            self.assertIn("error",self._request(json.dumps(other).encode()))
            pub.chmod(0o644)
            self.assertIn("error",self._request(json.dumps(request).encode()))
            pub.chmod(0o600)
        self.assertFalse(self.db.execute("SELECT name FROM sqlite_master "
            "WHERE name='nexo_readonly_exec'").fetchone())

    def test_readonly_rpc_default_disabled(self):
        request={"action":"readonly_prepare","plan_id":self.plan,
                 "device_id":self.device,"operation":"git.status",
                 "target":"nexo-commander"}
        with patch.dict("os.environ",{"NEXO_READONLY_EXEC_ENABLED":"no"}):
            self.assertIn("error",self._request(json.dumps(request).encode()))
            self.assertIn("error",self._request(json.dumps({
                "action":"readonly_complete","challenge_id":str(uuid.uuid4()),
                "response":{"id":"forged"}}).encode()))
        self.assertIn("error",self._request(json.dumps({
            "action":"execute","plan_id":self.plan,"owner_approved":True}).encode()))

    def test_readonly_rpc_flag_cannot_bypass_missing_signed_plan_binding(self):
        with patch.dict("os.environ",{"NEXO_READONLY_EXEC_ENABLED":"yes"}):
            with patch.object(broker.readonly_exec,"prepare") as prep, patch.object(
                    broker.readonly_exec,"complete") as complete, patch.object(
                    broker.readonly_exec,"run_git_status") as runner:
                for payload in (
                    {"action":"readonly_prepare","plan_id":self.plan,
                     "device_id":self.device,"operation":"git.status",
                     "target":"nexo-commander"},
                    {"action":"readonly_complete","challenge_id":str(uuid.uuid4()),
                     "response":{"id":"signed-but-untrusted"}}):
                    result=self._request(json.dumps(payload).encode())
                    self.assertEqual(result["error"],
                                     "Read-only origin binding not deployed")
                    self.assertIs(result["executed"],False)
                prep.assert_not_called()
                complete.assert_not_called()
                runner.assert_not_called()
            self.assertEqual(self.db.execute(
                "SELECT count(*) FROM sqlite_master "
                "WHERE type='table' AND name='nexo_readonly_exec'"
                ).fetchone()[0],0)



if __name__=="__main__":
    unittest.main()
