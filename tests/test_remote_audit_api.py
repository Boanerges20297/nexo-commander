"""Private device-scoped audit API tests for NEXO Remote."""
from contextlib import closing
from pathlib import Path
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))

from starlette.testclient import TestClient
import agent_api
import device_registry
import terminal_audit
import terminal_policy


class RemoteAuditApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old_db=device_registry.DB
        device_registry.DB=Path(self.tmp.name)/"devices.sqlite3"
        self.device=str(uuid.uuid4())
        self.other=str(uuid.uuid4())
        self.secret="a"*64
        self.other_secret="b"*64
        self.assertTrue(device_registry.enroll_once(
            self.device,"one","windows",self.secret))
        with closing(device_registry.connection()) as db:
            db.execute("""INSERT INTO devices
                (device_id,hostname,platform,secret_hash,enrolled_at,revoked)
                VALUES(?,?,?,?,?,0)""",
                (self.other,"two","linux",
                 device_registry.token_hash(self.other_secret),1))
        self._audit(self.device,"git status\n")
        self._audit(self.other,"docker ps\n")

    def tearDown(self):
        device_registry.DB=self.old_db
        self.tmp.cleanup()

    def _audit(self,device,command):
        item=terminal_policy.classify(command)
        with closing(device_registry.connection()) as db:
            db.execute("BEGIN IMMEDIATE")
            terminal_audit.append(
                db,event="queued",device_id=device,
                instance_id=str(uuid.uuid4()),
                session_id=str(uuid.uuid4()),risk=item["risk"],
                command_sha256=item["command_sha256"],
                command_redacted=item["redacted"])
            db.execute("COMMIT")

    def test_wrong_secret_is_rejected(self):
        with patch.object(agent_api,"_inside_vpn",return_value=True), TestClient(agent_api.app) as client:
            response=client.get(
                "/v1/remote/audit",
                params={"device_id":self.device},
                headers={"Authorization":"Bearer "+"f"*64})
        self.assertEqual(response.status_code,401)

    def test_device_sees_only_its_events(self):
        with patch.object(agent_api,"_inside_vpn",return_value=True), TestClient(agent_api.app) as client:
            response=client.get(
                "/v1/remote/audit",
                params={"device_id":self.device,"limit":30},
                headers={"Authorization":"Bearer "+self.secret})
        self.assertEqual(response.status_code,200,response.text)
        body=response.json()
        self.assertTrue(body["integrity"]["ok"])
        self.assertEqual(len(body["events"]),1)
        self.assertEqual(body["events"][0]["device_id"],self.device)
        self.assertIn("git status",body["events"][0]["command"])
        self.assertNotIn("docker ps",response.text)


if __name__=="__main__":
    unittest.main()
