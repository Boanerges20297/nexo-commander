"""Audit integration and chain integrity for NEXO v0.7."""
from pathlib import Path
import json
import sqlite3
import sys
import tempfile
import time
import unittest
import uuid

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE/"gateway"))
import device_registry
import file_jobs
import command_requests
import command_audit as audit


class CommandAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.original=device_registry.DB
        device_registry.DB=Path(self.tmp.name)/"audit.sqlite3"
        self.device=str(uuid.uuid4())
        self.secret="4"*64
        self.assertTrue(device_registry.enroll_once(self.device,"bta","Linux",self.secret))
        self.assertTrue(device_registry.heartbeat(self.device,self.secret,"linux-0.4.1"))

    def tearDown(self):
        device_registry.DB=self.original
        self.tmp.cleanup()

    def request(self, task="audit-check"):
        return command_requests.request_command(
            device_id=self.device,task_id=task,description="read only",
            argv=["uname","-s"],timeout_seconds=4)

    def test_full_lifecycle_same_transaction_and_no_secrets(self):
        requested=self.request()
        rid=requested["request_id"]
        with file_jobs.db_open() as db:
            self.assertEqual([x["event"] for x in audit.recent(db)],["requested"])
            self.assertTrue(command_requests.owner_action(db,action="approve",request_id=rid))
            self.assertEqual([x["event"] for x in audit.recent(db)],
                             ["approved","requested"])
            self.assertIsNone(command_requests.owner_action(db,action="approve",
                                                             request_id=str(uuid.uuid4())))
        job=file_jobs.claim(self.device,self.secret)
        self.assertEqual(job["argv"],["uname","-s"])
        self.assertTrue(file_jobs.complete(self.device,self.secret,job["job_id"],
                         {"exit_code":0,"stdout":"a secret in the output","stderr":""}))
        with file_jobs.db_open() as db:
            state=audit.verify(db)
            self.assertTrue(state["ok"],state)
            self.assertEqual(state["events"],4)
            self.assertEqual([r["event"] for r in audit.recent(db)],
                             ["agent_completed","agent_claimed","approved","requested"])
            raw=str(db.execute("SELECT * FROM nexo_command_audit").fetchall())
            self.assertNotIn(self.secret,raw)
            self.assertNotIn("a secret in the output",raw)
            self.assertNotIn("uname",raw)
            self.assertEqual(command_requests.result(db,rid)["status"],"done")

    def test_denied_task_cannot_write_approval_or_claim_event(self):
        req=self.request()
        self.assertFalse(file_jobs.complete(self.device,"0"*64,str(uuid.uuid4()),
                                            {"stdout":"no"}))
        self.assertIsNone(file_jobs.claim(self.device,"0"*64))
        with file_jobs.db_open() as db:
            self.assertEqual([r["event"] for r in audit.recent(db)],["requested"])
            self.assertEqual(command_requests.result(db,req["request_id"])["status"],
                             "pending owner approval")

    def test_rejected_and_cancelled_events(self):
        first=self.request("audit-reject")
        with file_jobs.db_open() as db:
            self.assertTrue(command_requests.owner_action(db,action="reject",
                                                          request_id=first["request_id"]))
        second=self.request("audit-cancel")
        with file_jobs.db_open() as db:
            self.assertTrue(command_requests.owner_action(db,action="approve",
                                                          request_id=second["request_id"]))
            self.assertTrue(command_requests.owner_action(db,action="revoke",
                                                          request_id=second["request_id"]))
            entries=audit.recent(db)
            self.assertIn("rejected",[x["event"] for x in entries])
            self.assertIn("cancelled",[x["event"] for x in entries])
            self.assertTrue(audit.verify(db)["ok"])
        self.assertEqual(file_jobs.claim(self.device,self.secret),{})

    def test_modified_event_is_detected(self):
        self.request()
        with file_jobs.db_open() as db:
            self.assertTrue(audit.verify(db)["ok"])
            db.execute("UPDATE nexo_command_audit SET task_id='tampered' WHERE id=1")
            integrity=audit.verify(db)
            self.assertFalse(integrity["ok"])
            self.assertEqual(integrity["bad_event_id"],1)
            db.execute("BEGIN IMMEDIATE")
            with self.assertRaises(RuntimeError):
                audit.append(db,event="requested",device_id=self.device,
                             request_id=str(uuid.uuid4()),task_id="again")
            db.execute("ROLLBACK")

    def test_transaction_rolls_back_audit(self):
        with file_jobs.db_open() as db:
            with self.assertRaises(RuntimeError):
                audit.append(db,event="requested",device_id=self.device,
                             request_id=str(uuid.uuid4()),task_id="test")
            db.execute("BEGIN IMMEDIATE")
            audit.append(db,event="requested",device_id=self.device,
                         request_id=str(uuid.uuid4()),task_id="test")
            db.execute("ROLLBACK")
            self.assertEqual(audit.verify(db)["events"],0)

    def test_chain_link_tampering_is_detected(self):
        self.request("first")
        self.request("second")
        with file_jobs.db_open() as db:
            self.assertTrue(audit.verify(db)["ok"])
            db.execute("UPDATE nexo_command_audit SET previous_hash=? WHERE id=2",
                       ("f"*64,))
            self.assertFalse(audit.verify(db)["ok"])

    def test_invalid_event_or_digest_rejected(self):
        with file_jobs.db_open() as db:
            db.execute("BEGIN IMMEDIATE")
            base={"device_id":self.device,"request_id":str(uuid.uuid4()),"task_id":"test"}
            with self.assertRaises(ValueError):
                audit.append(db,event="shell_root",**base)
            with self.assertRaises(ValueError):
                audit.append(db,event="approved",payload_sha256="bad",**base)
            db.execute("ROLLBACK")


if __name__=="__main__":
    unittest.main()
