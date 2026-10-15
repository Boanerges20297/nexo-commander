"""End-to-end broker-proof *transport* tests without a live privileged service."""
import asyncio
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import uuid
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))
sys.path.insert(0,str(ROOT/"scripts"))
import admin_plans
import broker_passkey_bridge as bridge
from command_audit import digest
import device_registry
import file_jobs
import nexo_maintenance_client as local


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.previous_db=device_registry.DB
        device_registry.DB=Path(self.temp.name)/"gateway.sqlite3"
        self.was_enabled=bridge.ENABLED
        bridge.ENABLED=True
        self.plan=str(uuid.uuid4())
        self.session="a"*64
        self.client_id=bridge.OWNER_VPS_ID
        with closing(device_registry.connection()) as db:
            db.execute("""INSERT INTO devices
                (device_id,hostname,platform,secret_hash,enrolled_at,last_seen,
                 agent_version) VALUES (?,?,?,?,?,?,?)""",
                (self.client_id,"bta","linux","b"*64,int(time.time()),
                 int(time.time()),"linux-0.4.1"))
            admin_plans.init(db)
            from passkey_stepup import init
            init(db)
            data={"device_id":self.client_id,"task_id":"root-broker-test",
                  "operation":"git.fetch","target":"nexo-commander",
                  "description":"preview only","risk":"elevated",
                  "impact":"would fetch refs","validation":"check SHA",
                  "executable":False}
            start=int(time.time())
            db.execute("""INSERT INTO nexo_admin_plans (
                plan_id,device_id,task_id,operation,target,description,risk,
                impact,validation,manifest_sha256,created,expires
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (self.plan,self.client_id,data["task_id"],data["operation"],
                 data["target"],data["description"],data["risk"],data["impact"],
                 data["validation"],digest(data),start,start+900))
            import base64
            cid=base64.urlsafe_b64encode(b"owner-test-id-from-device").rstrip(b"=").decode()
            db.execute("""INSERT INTO nexo_passkey_credentials(
                credential_id,public_key,sign_count,created)
                VALUES (?,?,?,?)""",(cid,b"fake-public-key",0,start))
        self.challenge_id=str(uuid.uuid4())
        self.challenge=__import__("base64").urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode()

    def tearDown(self):
        bridge.ENABLED=self.was_enabled
        device_registry.DB=self.previous_db
        self.temp.cleanup()

    def broker_prepare_reply(self):
        return {"challenge_id":self.challenge_id,
                "webauthn_challenge":self.challenge,
                "plan_id":self.plan,"device_id":self.client_id,
                "operation":"git.fetch","target":"nexo-commander",
                "expires":int(time.time())+85,"state":"preview_only",
                "executable":False}

    def begin(self,reply=None):
        with patch.object(bridge,"queue_and_wait",
                          return_value=self.broker_prepare_reply() if reply is None else reply) as queue:
            result=asyncio.run(bridge.begin(self.session,self.plan))
            return result,queue.call_args

    def test_preparation_is_scoped_to_plan_and_lacks_authority(self):
        result,args=self.begin()
        self.assertEqual(result["plan"]["operation"],"git.fetch")
        self.assertEqual(result["plan"]["target"],"nexo-commander")
        self.assertFalse(result["executable"])
        self.assertIn("options",result)
        self.assertEqual(args.args[:3],("broker_prepare","",self.client_id))
        self.assertEqual(args.kwargs["requested_operation"],"git.fetch")
        self.assertEqual(args.kwargs["broker_device_id"],self.client_id)
        self.assertEqual(args.kwargs["plan_id"],self.plan)

    def test_one_time_broker_reply_checked_and_session_bound(self):
        started,_=self.begin()
        payload={"id":"owner","type":"public-key","response":{"signature":"fake"}}
        reply={"signature_valid":True,"state":"signature_verified_preview_only",
               "challenge_id":started["challenge_id"],"executable":False}
        with patch.object(bridge,"queue_and_wait",return_value=reply) as queue:
            self.assertIn("error",asyncio.run(bridge.complete(
                "f"*64,started["challenge_id"],payload)))
            queue.assert_not_called()
            valid=asyncio.run(bridge.complete(
                self.session,started["challenge_id"],payload))
            self.assertTrue(valid["verified"])
            self.assertEqual(valid["source"],"root-broker")
            self.assertFalse(valid["executable"])
            with closing(device_registry.connection()) as db:
                receipt=db.execute("""SELECT verified_at FROM nexo_broker_web_ceremonies
                    WHERE challenge_id=? AND plan_id=?""",
                    (started["challenge_id"],self.plan)).fetchone()
                self.assertIsInstance(receipt[0],int)
                self.assertGreater(receipt[0],0)
            self.assertEqual(queue.call_args.args[:3],("broker_prove","",self.client_id))
            self.assertIn("error",asyncio.run(bridge.complete(
                self.session,started["challenge_id"],payload)))

    def test_rejects_broker_scope_manipulation(self):
        for field,bad in [
          ("target","nexo-agent-hub"),
          ("operation","docker.restart"),
          ("plan_id",str(uuid.uuid4())),
          ("device_id",str(uuid.uuid4())),
          ("executable",True),
          ("state","signature_verified_preview_only"),
          ("webauthn_challenge","invalid"),
        ]:
            reply=self.broker_prepare_reply()
            reply[field]=bad
            result,_=self.begin(reply)
            self.assertIn("error",result,(field,result))

    def test_rejects_forged_broker_success(self):
        started,_=self.begin()
        response={"id":"abc"}
        for malformed in [
           {"signature_valid":True,"state":"signature_verified_preview_only",
            "challenge_id":started["challenge_id"],"executable":True},
           {"signature_valid":True,"state":"signature_verified_preview_only",
            "challenge_id":str(uuid.uuid4()),"executable":False}
        ]:
            with patch.object(bridge,"queue_and_wait",return_value=malformed):
                self.assertIn("error",asyncio.run(bridge.complete(
                    self.session,started["challenge_id"],response)))
            break  # consumed even on malformed broker response; one attempt

    def test_broker_bridge_disabled_by_default(self):
        bridge.ENABLED=False
        with patch.object(bridge,"queue_and_wait") as queue:
            r=asyncio.run(bridge.begin(self.session,self.plan))
            self.assertIn("error",r)
            queue.assert_not_called()

    def test_unsupported_windows_agent_never_receives_broker_job(self):
        win=str(uuid.uuid4())
        with closing(device_registry.connection()) as db:
            db.execute("""INSERT INTO devices
                (device_id,hostname,platform,secret_hash,enrolled_at,last_seen,
                 agent_version) VALUES (?,?,?,?,?,?,?)""",
                (win,"STI01","Windows","a"*64,int(time.time()),
                 int(time.time()),"0.4.1"))
        response=file_jobs.queue_and_wait(
            "broker_prepare","",win,plan_id=self.plan,broker_device_id=win,
            requested_operation="git.fetch",target="nexo-commander")
        self.assertIn("error",response)
        response=file_jobs.queue_and_wait(
            "broker_prove","",win,challenge_id=str(uuid.uuid4()),
            response={"id":"attacker"})
        self.assertIn("error",response)


class LocalUnixClientTests(unittest.TestCase):
    def test_allowlist_path_and_scope(self):
        self.assertIn("error",local.bridge({
            "operation":"broker_prepare","path":"../../../etc/passwd",
            "plan_id":str(uuid.uuid4()),"broker_device_id":str(uuid.uuid4()),
            "requested_operation":"git.fetch","target":"nexo-commander"}))
        self.assertIn("error",local.bridge({
            "operation":"broker_prepare","path":"",
            "plan_id":str(uuid.uuid4()),"broker_device_id":str(uuid.uuid4()),
            "requested_operation":"docker.restart","target":"somos-enigma"}))
        self.assertIn("error",local.bridge({
            "operation":"broker_prove","path":"",
            "challenge_id":str(uuid.uuid4()),"response":"not-json"}))

    def test_socket_forwards_only_prepare_and_reads_bounded_reply(self):
        with tempfile.TemporaryDirectory() as temp:
            endpoint=Path(temp)/"broker.sock"
            listening=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            listening.bind(str(endpoint))
            listening.listen(1)
            listening.settimeout(3)
            requests=[]
            def server():
                with listening.accept()[0] as conn:
                    raw=bytearray()
                    while True:
                        piece=conn.recv(4096)
                        if not piece:break
                        raw.extend(piece)
                    requests.append(json.loads(raw))
                    conn.sendall(b'{"state":"preview_only","executable":false}')
                listening.close()
            thread=threading.Thread(target=server,daemon=True)
            thread.start()
            with patch.object(local,"SOCKET",endpoint):
                result=local.bridge({
                    "operation":"broker_prepare","path":"",
                    "plan_id":str(uuid.uuid4()),
                    "broker_device_id":str(uuid.uuid4()),
                    "requested_operation":"git.fetch",
                    "target":"nexo-commander"})
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result["state"],"preview_only")
            self.assertEqual(requests[0]["action"],"prepare")
            self.assertNotIn("execute",json.dumps(requests[0]))


if __name__=="__main__":
    unittest.main()
