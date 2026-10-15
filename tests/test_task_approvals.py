"""Tests for task-scoped approval policy."""
import importlib.util
from pathlib import Path
import sqlite3
import unittest

spec = importlib.util.spec_from_file_location(
    "task_approvals", Path(__file__).resolve().parents[1] / "gateway" / "task_approvals.py")
approvals = importlib.util.module_from_spec(spec)
spec.loader.exec_module(approvals)

class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
    def tearDown(self):
        self.db.close()
    def test_task_scope_and_revoke(self):
        token = approvals.issue(self.db, owner_verified=True, device_id="vps",
                                task_id="task1", operations=["write_text"])
        self.assertTrue(approvals.authorize(self.db, token=token, device_id="vps",
                                            task_id="task1", operation="write_text"))
        self.assertFalse(approvals.authorize(self.db, token=token, device_id="sti",
                                             task_id="task1", operation="write_text"))
        self.assertFalse(approvals.authorize(self.db, token=token, device_id="vps",
                                             task_id="task2", operation="write_text"))
        self.assertFalse(approvals.authorize(self.db, token=token, device_id="vps",
                                             task_id="task1", operation="run_process"))
        approvals.revoke(self.db, token)
        self.assertFalse(approvals.authorize(self.db, token=token, device_id="vps",
                                             task_id="task1", operation="write_text"))
    def test_active_task_without_token_and_revocation(self):
        approvals.issue(self.db, owner_verified=True, device_id="vps",
                        task_id="task-a", operations=["write_text"])
        self.assertEqual(approvals.active_task(self.db, device_id="vps",
                                               operation="write_text"), "task-a")
        self.assertIsNone(approvals.active_task(self.db, device_id="sti",
                                                operation="write_text"))
        approvals.issue(self.db, owner_verified=True, device_id="vps",
                        task_id="task-b", operations=["write_text"])
        self.assertIsNone(approvals.active_task(self.db, device_id="vps",
                                                operation="write_text"))
        self.assertEqual(approvals.revoke_task(self.db, device_id="vps",
                                               task_id="task-b"), 1)
        self.assertEqual(approvals.active_task(self.db, device_id="vps",
                                               operation="write_text"), "task-a")
        self.assertEqual(approvals.revoke_task(self.db, device_id="vps",
                                               task_id="task-a"), 1)
        self.assertIsNone(approvals.active_task(self.db, device_id="vps",
                                                operation="write_text"))

    def test_destructive_is_one_use(self):
        token = approvals.issue(self.db, owner_verified=True, device_id="vps",
                                task_id="task1", operations=["delete"], destructive=True)
        args = dict(token=token, device_id="vps", task_id="task1",
                    operation="delete", destructive=True)
        self.assertTrue(approvals.authorize(self.db, **args))
        self.assertFalse(approvals.authorize(self.db, **args))
    def test_unverified_owner_cannot_issue(self):
        with self.assertRaises(PermissionError):
            approvals.issue(self.db, owner_verified=False, device_id="vps",
                            task_id="task1", operations=["run_process"])
    def test_no_privilege_escalation(self):
        with self.assertRaises(ValueError):
            approvals.issue(self.db, owner_verified=True, device_id="vps",
                            task_id="task1", operations=["delete"])
        with self.assertRaises(ValueError):
            approvals.issue(self.db, owner_verified=True, device_id="vps",
                            task_id="task1", operations=["delete", "reboot"], destructive=True)

if __name__ == "__main__":
    unittest.main()
