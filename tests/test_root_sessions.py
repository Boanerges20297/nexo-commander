"""Regression tests for explicitly enrolled owner-root Remote lease."""
import os
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"gateway"))
import root_sessions
import terminal_jobs
import passkey_stepup

DEVICE=str(uuid.uuid4())
INSTANCE=str(uuid.uuid4())
SESSION="a"*64


class RootSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"state.db"
        self.patches=[
            patch.object(root_sessions,"ROOT_DEVICE",DEVICE),
            patch.object(root_sessions,"EXTRA_ROOT_DEVICES",frozenset()),
            patch.object(root_sessions,"connection",self.connect),
            patch.object(root_sessions,"rp_config",
                         lambda:("https://nexo.neuro-diagnosis.tech",
                                 "nexo.neuro-diagnosis.tech")),
        ]
        for p in self.patches:p.start()
        with closing(self.connect()) as db:
            terminal_jobs.init(db)
            root_sessions.init(db)
            passkey_stepup.init(db)
            db.execute("""INSERT INTO nexo_remote_agents
            VALUES(?,?,?,?,?,?,?,?)""",(DEVICE,INSTANCE,"root",
                  "Linux","/bin/sh",1234,int(time.time()),int(time.time())))
            db.execute("""INSERT INTO nexo_passkey_credentials
                (credential_id,public_key,sign_count,created)
                VALUES('owner','test-key',0,?)""",(int(time.time()),))

    def tearDown(self):
        for p in reversed(self.patches):p.stop()
        self.tmp.cleanup()

    def connect(self):
        return sqlite3.connect(self.path,timeout=5,isolation_level=None)

    def test_other_device_never_needs_privileged_grant(self):
        self.assertIsNone(root_sessions.require(str(uuid.uuid4()),INSTANCE))

    def test_root_requires_explicit_owner_biometric_confirmation(self):
        req=root_sessions.require(DEVICE,INSTANCE)
        self.assertEqual(req["status"],"owner_passkey_required")
        self.assertFalse(self.valid())
        with closing(self.connect()) as db:
            self.assertEqual(len(root_sessions.pending(db)),1)

    def valid(self):
        with closing(self.connect()) as db:
            return root_sessions.valid(db,DEVICE,INSTANCE)

    def test_queued_work_is_not_delivered_after_root_revocation(self):
        import json
        job_id=str(uuid.uuid4())
        with closing(self.connect()) as db:
            db.execute("""INSERT INTO nexo_terminal_jobs
                (job_id,device_id,instance_id,action,payload,state,created)
                VALUES(?,?,?,?,?,'queued',?)""",
                (job_id,DEVICE,INSTANCE,"input",json.dumps({
                    "session_id":str(uuid.uuid4()),
                    "data":"git push origin main\n"}),int(time.time())))
        with patch.object(terminal_jobs,"ENABLED",True),patch.object(
                terminal_jobs,"_auth",return_value=True),patch.object(
                terminal_jobs,"connection",self.connect):
            result=terminal_jobs.claim(DEVICE,"test",INSTANCE)
        self.assertEqual(result,{})
        with closing(self.connect()) as db:
            state=db.execute("SELECT state FROM nexo_terminal_jobs WHERE job_id=?",
                             (job_id,)).fetchone()[0]
        self.assertEqual(state,"queued")

    def test_unconfigured_root_agent_fails_closed(self):
        with patch.object(root_sessions,"ROOT_DEVICE",""), patch.object(
                terminal_jobs,"ENABLED",True),patch.object(
                terminal_jobs,"connection",self.connect),patch.object(
                terminal_jobs,"_pick",lambda device_id="":(DEVICE,INSTANCE)):
            reply=terminal_jobs.queue_and_wait("start",DEVICE)
        self.assertIn("bloqueado",reply.get("error",""))

    def test_different_instance_is_not_authorized(self):
        req=root_sessions.require(DEVICE,str(uuid.uuid4()))
        self.assertIn("error",req)

    def test_second_root_vps_requires_separate_passkey_and_lease(self):
        another=str(uuid.uuid4())
        another_instance=str(uuid.uuid4())
        with patch.object(root_sessions,"EXTRA_ROOT_DEVICES",frozenset({another})):
            with closing(self.connect()) as db:
                db.execute("""INSERT INTO nexo_remote_agents
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (another,another_instance,"root","Linux","/bin/sh",
                     5678,int(time.time()),int(time.time())))
            first=root_sessions.require(DEVICE,INSTANCE)
            second=root_sessions.require(another,another_instance)
            self.assertEqual(first["status"],"owner_passkey_required")
            self.assertEqual(second["status"],"owner_passkey_required")
            self.assertNotEqual(first["request_id"],second["request_id"])
            with closing(self.connect()) as db:
                self.assertEqual({r["device_id"] for r in root_sessions.pending(db)},
                                 {DEVICE,another})
                root_sessions.init(db)
                db.execute("""INSERT INTO nexo_root_leases
                    (device_id,instance_id,expires,revoked,request_id)
                    VALUES(?,?,?,?,?)""",
                    (DEVICE,INSTANCE,int(time.time())+300,0,first["request_id"]))
                self.assertTrue(root_sessions.valid(db,DEVICE,INSTANCE))
                self.assertFalse(root_sessions.valid(db,another,another_instance))
                self.assertTrue(root_sessions.revoke(db,another)["revoked"])
                self.assertTrue(root_sessions.valid(db,DEVICE,INSTANCE))
                self.assertFalse(root_sessions.valid(db,another,another_instance))
                self.assertTrue(root_sessions.revoke(db,DEVICE)["revoked"])
                self.assertFalse(root_sessions.valid(db,DEVICE,INSTANCE))

    def test_unknown_root_stays_blocked_when_two_devices_are_configured(self):
        unknown=str(uuid.uuid4())
        with patch.object(root_sessions,"EXTRA_ROOT_DEVICES",
                          frozenset({str(uuid.uuid4())})),patch.object(
                          terminal_jobs,"ENABLED",True),patch.object(
                          terminal_jobs,"connection",self.connect),patch.object(
                          terminal_jobs,"_pick",lambda device_id="":(unknown,INSTANCE)):
            with closing(self.connect()) as db:
                db.execute("""INSERT INTO nexo_remote_agents VALUES(?,?,?,?,?,?,?,?)""",
                    (unknown,INSTANCE,"root","Linux","/bin/sh",5678,
                     int(time.time()),int(time.time())))
            response=terminal_jobs.queue_and_wait("start",unknown)
        self.assertIn("bloqueado",response.get("error",""))

    def test_owner_proof_grants_only_this_instance_and_prevents_replay(self):
        req=root_sessions.require(DEVICE,INSTANCE)
        with patch.object(root_sessions,"_authentication_options",
                          lambda **kw:{"challenge":"mock"}):
            with closing(self.connect()) as db:
                started=root_sessions.begin(db,SESSION,req["request_id"])
        self.assertIn("challenge_id",started)
        verified=SimpleNamespace(user_verified=True,
                                  credential_id=b"owner",new_sign_count=1)
        with patch.object(root_sessions,"_verify_authentication",
                          lambda *args,**kw:verified),patch.object(
                          root_sessions,"_b64",lambda value:"owner"):
            with closing(self.connect()) as db:
                authorized=root_sessions.complete(
                    db,SESSION,started["challenge_id"],{"id":"owner"})
            self.assertTrue(authorized["authorized"])
            self.assertTrue(self.valid())
            self.assertIsNone(root_sessions.require(DEVICE,INSTANCE))
            with closing(self.connect()) as db:
                replay=root_sessions.complete(
                    db,SESSION,started["challenge_id"],{"id":"owner"})
            self.assertIn("error",replay)
        with closing(self.connect()) as db:
            self.assertFalse(root_sessions.valid(db,DEVICE,str(uuid.uuid4())))
            self.assertTrue(root_sessions.revoke(db,DEVICE)["revoked"])
        self.assertFalse(self.valid())


if __name__=="__main__":
    unittest.main()
