"""Security regression tests for owner-approved Docker broker (no Docker daemon needed)."""
from contextlib import closing
from pathlib import Path
import sys
import tempfile
import threading
import time
import types
import unittest
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gateway"))
sys.path.insert(0, str(ROOT / "scripts"))

import device_registry
import docker_tasks
import nexo_docker_ops
import root_sessions
import task_approvals
import terminal_jobs


class AgentBrokerTests(unittest.TestCase):
    def test_no_shell_and_fixed_argv(self):
        received = []
        def fake_run(argv, **kwargs):
            received.append((argv, kwargs))
            return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")
        for job in (
            {"kind": "containers", "target": "", "network": ""},
            {"kind": "container", "target": "somos-enigma", "network": ""},
            {"kind": "network", "target": "somos-enigma-internal", "network": ""},
            {"kind": "logs", "target": "somos-enigma", "network": ""},
            {"kind": "network.connect", "target": "bta-license-admin",
             "network": "bta-license-internal"},
            {"kind": "container.restart", "target": "somos-enigma", "network": ""},
        ):
            job["action"] = ("docker_query" if job["kind"] in nexo_docker_ops.QUERIES
                             else "docker_mutate")
            result = nexo_docker_ops.handle(job, runner=fake_run)
            self.assertTrue(result["ok"], result)
        self.assertEqual(len(received), 6)
        self.assertTrue(all(x[1]["shell"] is False for x in received))
        self.assertEqual(received[-2][0],
            ["docker", "network", "connect", "bta-license-internal", "bta-license-admin"])
        self.assertEqual(received[-1][0],
            ["docker", "restart", "-t", "4", "somos-enigma"])

    def test_reject_injected_target_extra_args_and_unwanted_actions(self):
        for job in (
            {"kind": "container", "target": "-f"},
            {"kind": "network", "target": "foo;reboot"},
            {"kind": "logs", "target": "x\nwhoami"},
            {"kind": "network.connect", "target": "x", "network": "../host"},
            {"kind": "container.stop", "target": "somos-enigma"},
            {"kind": "container.restart", "target": "x", "network": "unexpected"},
            {"kind": "containers", "target": "x"},
            {"kind": "containers", "target": "", "arbitrary": "yes"},
        ):
            with self.subTest(job=job):
                job.setdefault("action", "docker_query" if job["kind"] in
                               nexo_docker_ops.QUERIES else "docker_mutate")
                self.assertIn("error", nexo_docker_ops.handle(
                    job, runner=lambda *a, **k: self.fail("Never execute invalid job")))

    def test_mutation_cannot_hide_in_read_only_job(self):
        result = nexo_docker_ops.handle(
            {"action": "docker_query", "kind": "container.restart",
             "target": "somos-enigma"},
            runner=lambda *a, **kw: self.fail("Should never execute"))
        self.assertIn("error", result)

    def test_sti_vpn_diagnostics_are_read_only_fixed_argv(self):
        argv = nexo_docker_ops.command(
            {"action": "docker_query", "kind": "sti-vpn", "target": "", "network": ""})
        self.assertEqual(argv, [
            "python3", "/opt/nexo-commander/scripts/nexo_peer_access.py", "check"])
        self.assertEqual(docker_tasks._checked("sti-vpn", ""),
                         {"kind": "sti-vpn", "target": "", "network": ""})

    def test_sti_vpn_reconcile_requires_mutation_class_and_no_arguments(self):
        argv = nexo_docker_ops.command(
            {"action": "docker_mutate", "kind": "sti-vpn.reconcile",
             "target": "", "network": ""})
        self.assertEqual(argv, [
            "python3", "/opt/nexo-commander/scripts/nexo_peer_access.py", "apply"])
        for kind, target, network, action in (
            ("sti-vpn", "somos-enigma", "", "docker_query"),
            ("sti-vpn.reconcile", "somos-enigma", "", "docker_mutate"),
            ("sti-vpn.reconcile", "", "wg-easy_default", "docker_mutate"),
            ("sti-vpn.reconcile", "", "", "docker_query"),
        ):
            with self.subTest(kind=kind, target=target, action=action):
                self.assertIn("error", nexo_docker_ops.handle(
                    {"action": action, "kind": kind,
                     "target": target, "network": network},
                    runner=lambda *a, **kw: self.fail("No execution on invalid job")))

    def test_redacts_sensitive_log_lines_and_limits_output(self):
        def fake_run(*args, **kwargs):
            return types.SimpleNamespace(returncode=0,
                stdout="token=abcdef1234 Authorization: Bearer aaaabbbbcccc password=hunter2\n"
                       + '{"secret":"json_password_12345","token":"some token long"}\\n'
                       + "z" * 13000, stderr="")
        result = nexo_docker_ops.handle(
            {"action": "docker_query", "kind": "logs", "target": "somos-enigma"},
            runner=fake_run)
        self.assertNotIn("abcdef1234", result["output"])
        self.assertNotIn("aaaabbbbcccc", result["output"])
        self.assertNotIn("hunter2", result["output"])
        self.assertNotIn("json_password_12345", result["output"])
        self.assertNotIn("some token long", result["output"])
        self.assertTrue(result["truncated"])
        self.assertLessEqual(len(result["output"]), 12000)


class GatewayBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original_db = device_registry.DB
        self.old_enabled = terminal_jobs.ENABLED
        self.old_root = root_sessions.ROOT_DEVICE
        self.old_broker = docker_tasks.ROOT_DEVICE
        device_registry.DB = Path(self.temp.name) / "devices.sqlite3"
        terminal_jobs.ENABLED = True
        self.device = str(uuid.uuid4())
        self.secret = "s" * 64
        self.instance = str(uuid.uuid4())
        root_sessions.ROOT_DEVICE = self.device
        docker_tasks.ROOT_DEVICE = self.device
        self.assertTrue(device_registry.enroll_once(
            self.device, "vps", "Linux", self.secret))
        self.assertTrue(terminal_jobs.heartbeat(
            self.device, self.secret, instance_id=self.instance,
            launcher_user="root", platform="Linux", shell="/bin/bash", pid=1234))

    def tearDown(self):
        root_sessions.ROOT_DEVICE = self.old_root
        docker_tasks.ROOT_DEVICE = self.old_broker
        terminal_jobs.ENABLED = self.old_enabled
        device_registry.DB = self.original_db
        self.temp.cleanup()

    def test_invalid_operation_never_queues(self):
        for kind, target, network in (
            ("container.stop", "somos-enigma", ""),
            ("network.connect", "somos-enigma", "bad/network"),
            ("container.start", "-it", ""),
            ("containers", "", ""),
        ):
            out = docker_tasks.operation(kind, target, network)
            self.assertIn("error", out)
        with closing(device_registry.connection()) as db:
            terminal_jobs.init(db)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM nexo_terminal_jobs").fetchone()[0], 0)

    def grant_root(self):
        with closing(device_registry.connection()) as db:
            root_sessions.init(db)
            db.execute("""INSERT INTO nexo_root_leases
                (device_id,instance_id,expires,revoked,request_id)
                VALUES(?,?,?,?,?)""",
                (self.device,self.instance,int(time.time())+300,0,str(uuid.uuid4())))

    def test_biometric_required_before_owner_can_request_mutation(self):
        first = docker_tasks.operation("container.restart", "somos-enigma")
        self.assertEqual(first.get("status"), "owner_passkey_required")
        with closing(device_registry.connection()) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM nexo_terminal_jobs").fetchone()[0], 0)
        self.grant_root()
        second = docker_tasks.operation("container.restart", "somos-enigma")
        self.assertEqual(second.get("status"), "approval_required")

    def test_sti_vpn_route_repair_requires_biometric_and_exact_owner_consent(self):
        pending_passkey = docker_tasks.operation("sti-vpn.reconcile", "")
        self.assertEqual(pending_passkey.get("status"), "owner_passkey_required")
        with closing(device_registry.connection()) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM nexo_terminal_jobs").fetchone()[0], 0)
        self.grant_root()
        pending_owner = docker_tasks.operation("sti-vpn.reconcile", "")
        self.assertEqual(pending_owner.get("status"), "approval_required")
        self.assertEqual(pending_owner.get("operation"), "sti-vpn.reconcile ")
        with closing(device_registry.connection()) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM nexo_terminal_jobs").fetchone()[0], 0)

    def test_owner_must_approve_exact_payload_and_then_grant_is_single_use(self):
        self.grant_root()
        req = docker_tasks.operation("network.connect", "bta-license-admin",
                                     "bta-license-internal")
        self.assertEqual(req["status"], "approval_required", req)
        self.assertNotIn("job_id", req)
        with closing(device_registry.connection()) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM nexo_terminal_jobs").fetchone()[0], 0)
        with patch.object(docker_tasks, "_queue", return_value={"ok": True}) as submit:
            # No grant for another target, operation or agent instance.
            still = docker_tasks.operation("container.restart", "bta-license-admin")
            self.assertEqual(still["status"], "approval_required")
            self.assertFalse(submit.called)
            payload = docker_tasks._checked(
                "network.connect", "bta-license-admin", "bta-license-internal")
            task = docker_tasks._task_id(self.device, self.instance, payload)
            with closing(device_registry.connection()) as db:
                db.execute("BEGIN IMMEDIATE")
                task_approvals.issue(db, owner_verified=True,
                    device_id=self.device, task_id=task,
                    operations=["docker_critical"], ttl_seconds=300)
                db.execute("COMMIT")
            approved = docker_tasks.operation(
                "network.connect", "bta-license-admin", "bta-license-internal")
            self.assertEqual(approved, {"ok": True})
            self.assertEqual(submit.call_args.args[2], payload)
            self.assertEqual(submit.call_args.args[3], task)

    def test_approval_reissued_after_same_docker_task_was_consumed(self):
        self.grant_root()
        first = docker_tasks.operation("container.restart", "somos-enigma")
        self.assertEqual(first["status"], "approval_required")
        payload = docker_tasks._checked("container.restart", "somos-enigma")
        task = docker_tasks._task_id(self.device, self.instance, payload)
        with closing(device_registry.connection()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE nexo_portal_requests SET status='approved' WHERE request_id=?",
                       (first["request_id"],))
            task_approvals.issue(
                db, owner_verified=True, device_id=self.device,
                task_id=task, operations=["docker_critical"], ttl_seconds=300)
            task_approvals.revoke_task(db, device_id=self.device, task_id=task)
            db.execute("COMMIT")
        second = docker_tasks.operation("container.restart", "somos-enigma")
        self.assertEqual(second["status"], "approval_required")
        self.assertNotEqual(second["request_id"], first["request_id"])
        with closing(device_registry.connection()) as db:
            row = db.execute("SELECT status FROM nexo_portal_requests WHERE request_id=?",
                             (second["request_id"],)).fetchone()
        self.assertEqual(row[0], "pending")

    def test_exact_grant_consumed_when_queued_and_cannot_be_replayed(self):
        self.grant_root()
        payload = docker_tasks._checked(
            "container.start", "somos-enigma")
        task = docker_tasks._task_id(self.device, self.instance, payload)
        with closing(device_registry.connection()) as db:
            db.execute("BEGIN IMMEDIATE")
            task_approvals.issue(db, owner_verified=True,
                device_id=self.device, task_id=task,
                operations=["docker_critical"], ttl_seconds=300)
            db.execute("COMMIT")
        jobs = []
        def worker():
            until = time.monotonic() + 5
            while time.monotonic() < until:
                job = terminal_jobs.claim(self.device, self.secret, self.instance)
                if job and job.get("action") == "docker_mutate":
                    jobs.append(job)
                    terminal_jobs.complete(
                        self.device, self.secret, self.instance, job["job_id"],
                        {"ok": True})
                    return
                time.sleep(0.02)
        thread = threading.Thread(target=worker)
        thread.start()
        result = docker_tasks.operation("container.start", "somos-enigma")
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertTrue(result.get("ok"), result)
        self.assertEqual(jobs[0]["kind"], "container.start")
        self.assertEqual(jobs[0]["action"], "docker_mutate")
        with closing(device_registry.connection()) as db:
            self.assertFalse(task_approvals.exact_task_approved(
                db, device_id=self.device, task_id=task,
                operation="docker_critical"))
        retry = docker_tasks.operation("container.start", "somos-enigma")
        self.assertEqual(retry.get("status"), "approval_required")
        with closing(device_registry.connection()) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM nexo_terminal_jobs").fetchone()[0], 0)

    def test_root_authorization_status_is_read_only(self):
        state = docker_tasks.root_authorization_status()
        self.assertEqual(state["state"], "passkey_required")
        with closing(device_registry.connection()) as db:
            root_sessions.init(db)
            self.assertEqual(db.execute(
                "SELECT count(*) FROM nexo_root_requests").fetchone()[0], 0)
        pending = root_sessions.require(self.device, self.instance)
        self.assertEqual(pending["status"], "owner_passkey_required")
        self.assertEqual(docker_tasks.root_authorization_status()["state"],
                         "awaiting_passkey")

    def test_mutating_job_is_not_claimed_after_biometric_expiry(self):
        # A previously queued privileged job may not execute after expiry,
        # even if it somehow remains in the persistent job table.
        job_id = str(uuid.uuid4())
        payload = '{"kind":"container.restart","target":"somos-enigma","network":""}'
        with closing(device_registry.connection()) as db:
            terminal_jobs.init(db)
            db.execute("""INSERT INTO nexo_terminal_jobs
                (job_id,device_id,instance_id,action,payload,state,created)
                VALUES(?,?,?,'docker_mutate',?,'queued',?)""",
                (job_id,self.device,self.instance,payload,int(time.time())))
        self.assertFalse(terminal_jobs.claim(self.device,self.secret,self.instance))
        self.grant_root()
        claimed = terminal_jobs.claim(self.device,self.secret,self.instance)
        self.assertEqual(claimed["job_id"],job_id)
        self.assertEqual(claimed["action"],"docker_mutate")

    def test_only_broker_job_claimable_without_root_shell_lease(self):
        now = int(time.time())
        with closing(device_registry.connection()) as db:
            terminal_jobs.init(db)
            db.execute("""INSERT INTO nexo_terminal_jobs
                (job_id,device_id,instance_id,action,payload,state,created)
                VALUES(?,?,?,?,?,'queued',?)""",
                (str(uuid.uuid4()), self.device, self.instance,
                 "start", '{"session_id": ""}', now-1))
        received = []
        def worker():
            until = time.monotonic() + 5
            while time.monotonic() < until:
                job = terminal_jobs.claim(self.device, self.secret, self.instance)
                if job and job.get("action") == "docker_query":
                    received.append(job)
                    terminal_jobs.complete(self.device, self.secret,
                        self.instance, job["job_id"], {"ok": True})
                    return
                time.sleep(0.03)
        thread = threading.Thread(target=worker)
        thread.start()
        result = docker_tasks.query("containers")
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertTrue(result.get("ok"), result)
        self.assertEqual(received[0]["action"], "docker_query")
        with closing(device_registry.connection()) as db:
            row = db.execute("""SELECT state FROM nexo_terminal_jobs
                                WHERE action='start'""").fetchone()
            self.assertEqual(row[0], "queued")


if __name__ == "__main__":
    unittest.main()
