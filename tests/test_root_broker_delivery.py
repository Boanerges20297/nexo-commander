"""End-to-end Agent Hub root broker delivery regressions.

The owner-root agent may read fixed-schema Docker diagnostics without opening
an interactive root terminal. All mutations stay behind WebAuthn leases.
"""
from contextlib import closing
from pathlib import Path
import json
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gateway"))
from starlette.testclient import TestClient
import agent_api
import device_registry
import root_sessions
import terminal_jobs


class RootBrokerDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.device = str(uuid.uuid4())
        self.instance = str(uuid.uuid4())
        self.secret = "a" * 64
        self.patches = [
            patch.object(device_registry, "DB", Path(self.tmp.name) / "db.sqlite3"),
            patch.object(root_sessions, "ROOT_DEVICE", self.device),
            patch.object(terminal_jobs, "ENABLED", True),
            patch.object(agent_api, "_inside_vpn", return_value=True),
        ]
        for p in self.patches:
            p.start()
        self.assertTrue(device_registry.enroll_once(
            self.device, "vps-root", "Linux", self.secret))
        self.assertTrue(terminal_jobs.heartbeat(
            self.device, self.secret, instance_id=self.instance,
            launcher_user="root", platform="Linux",
            shell="/usr/bin/bash", pid=12345))
        self.client = TestClient(agent_api.app)

    def tearDown(self):
        self.client.close()
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def queue(self, action, kind, target=""):
        job_id = str(uuid.uuid4())
        payload = json.dumps({"kind": kind, "target": target, "network": ""})
        with closing(device_registry.connection()) as db:
            terminal_jobs.init(db)
            db.execute("""INSERT INTO nexo_terminal_jobs
                (job_id, device_id, instance_id, action, payload, state, created)
                VALUES (?,?,?,?,?,'queued',?)""",
                (job_id, self.device, self.instance, action, payload, int(time.time())))
        return job_id

    def receive(self, secret=None):
        response = self.client.get(
            "/v1/remote/next",
            params={"device_id": self.device, "instance_id": self.instance},
            headers={"Authorization": "Bearer " + (secret or self.secret)})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_docker_query_reaches_root_agent_without_biometric_lease(self):
        job_id = self.queue("docker_query", "containers")
        result = self.receive()
        self.assertEqual(result["job"]["job_id"], job_id)
        self.assertEqual(result["job"]["action"], "docker_query")
        # Root interactive shells are still explicitly revoked.
        self.assertTrue(result["revoke_all"])

    def test_docker_mutation_does_not_cross_without_passkey(self):
        job_id = self.queue("docker_mutate", "container.restart", "somos-enigma")
        result = self.receive()
        self.assertIsNone(result["job"])
        self.assertTrue(result["revoke_all"])
        with closing(device_registry.connection()) as db:
            state = db.execute(
                "SELECT state FROM nexo_terminal_jobs WHERE job_id=?",
                (job_id,)).fetchone()[0]
        self.assertEqual(state, "queued")

    def test_mutation_crosses_after_current_instance_owner_lease(self):
        job_id = self.queue("docker_mutate", "container.restart", "somos-enigma")
        with closing(device_registry.connection()) as db:
            root_sessions.init(db)
            db.execute("""INSERT INTO nexo_root_leases
                (device_id,instance_id,expires,revoked,request_id)
                VALUES(?,?,?,?,?)""",
                (self.device, self.instance, int(time.time())+240, 0,
                 str(uuid.uuid4())))
        result = self.receive()
        self.assertEqual(result["job"]["job_id"], job_id)
        self.assertFalse(result["revoke_all"])

    def test_wrong_secret_stays_denied(self):
        response = self.client.get(
            "/v1/remote/next",
            params={"device_id": self.device, "instance_id": self.instance},
            headers={"Authorization": "Bearer " + "f" * 64})
        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
