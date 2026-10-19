"""NEXO Remote command-risk and audit tests."""
from pathlib import Path
import sqlite3
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))

import terminal_audit
import terminal_policy


class TerminalPolicyTests(unittest.TestCase):
    def test_normal_workflow_stays_direct(self):
        for command in (
            "git status\n",
            "git pull --ff-only\n",
            "python -m unittest tests.test_api\n",
            "docker ps\n",
            "Get-ChildItem C:\\Projetos\n",
        ):
            result=terminal_policy.classify(command)
            self.assertEqual(result["risk"],"normal",command)
            self.assertEqual(len(result["command_sha256"]),64)

    def test_critical_operations_require_gate(self):
        for command in (
            "sudo systemctl restart nginx\n",
            "systemctl restart nexo-gateway\n",
            "git push origin main\n",
            "docker restart nexo-gateway\n",
            "iptables -L\n",
            "icacls C:\\Projetos /grant User:F\n",
        ):
            self.assertIn(
                terminal_policy.classify(command)["risk"],
                ("critical","destructive"),command)

    def test_destructive_operations_are_distinct(self):
        for command in (
            "rm -rf /tmp/example\n",
            "git reset --hard HEAD~1\n",
            "docker system prune -f\n",
            "Restart-Computer\n",
        ):
            self.assertEqual(
                terminal_policy.classify(command)["risk"],
                "destructive",command)

    def test_simple_deletions_are_destructive(self):
        for command in (
            "Remove-Item C:\\dados\\arquivo.txt\n",
            "del C:\\dados\\arquivo.txt\n",
            "rm -f /tmp/dados.txt\n",
            "rmdir C:\\dados\n",
        ):
            self.assertEqual(terminal_policy.classify(command)["risk"],
                             "destructive",command)

    def test_windows_service_and_firewall_mutations_require_approval(self):
        for command in (
            "Stop-Service NEXO\n",
            "Restart-Service Spooler\n",
            "Set-ExecutionPolicy Bypass\n",
            "Set-NetFirewallProfile -Profile Domain -Enabled False\n",
            "Remove-NetFirewallRule -DisplayName Demo\n",
        ):
            self.assertEqual(terminal_policy.classify(command)["risk"],
                             "critical",command)

    def test_compose_mutations_and_image_retagging_require_owner_gate(self):
        for command in (
            "docker compose up -d --no-deps gateway agenthub\n",
            "docker compose --project-directory /opt/nexo --env-file /etc/nexo/test.env -p nexo-gateway -f compose.yaml up -d gateway\n",
            'COMPOSE_FILES="$(docker inspect nexo-gateway)"; ARGS=(-f compose.yaml); docker compose "${ARGS[@]}" up -d gateway\n',
            "podman compose up --detach service\n",
            "docker compose down\n",
            "docker tag nexo-gateway:old nexo-gateway:latest\n",
            "docker image tag nexo-gateway:old nexo-gateway:latest\n",
        ):
            with self.subTest(command=command):
                self.assertIn(terminal_policy.classify(command)["risk"], ("critical","destructive"))
        for command in (
            "docker compose config --quiet\n",
            "docker compose ps\n",
            "docker image inspect nexo-gateway:latest\n",
        ):
            with self.subTest(command=command):
                self.assertEqual(terminal_policy.classify(command)["risk"], "normal")

    def test_docker_run_rm_option_is_not_a_delete_command(self):
        self.assertEqual(
            terminal_policy.classify("docker run --rm alpine echo ok\n")["risk"],
            "normal")

    def test_common_secrets_are_redacted(self):
        value=terminal_policy.redact(
            "curl -H 'Authorization: Bearer abcdef123456789' "
            "--token supersecret password=hunter2")
        self.assertNotIn("abcdef123456789",value)
        self.assertNotIn("supersecret",value)
        self.assertNotIn("hunter2",value)

    def test_task_id_binds_exact_session_and_command(self):
        one=terminal_policy.approval_task_id(
            "d","i","s","a"*64)
        two=terminal_policy.approval_task_id(
            "d","i","other","a"*64)
        self.assertNotEqual(one,two)
        self.assertTrue(one.startswith("term-"))


class TerminalAuditTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:",isolation_level=None)

    def tearDown(self):
        self.db.close()

    def append(self,command="git status\n",risk="normal"):
        item=terminal_policy.classify(command)
        self.db.execute("BEGIN IMMEDIATE")
        terminal_audit.append(
            self.db,event="queued",device_id="device",
            instance_id="instance",session_id="session",risk=risk,
            command_sha256=item["command_sha256"],
            command_redacted=item["redacted"])
        self.db.execute("COMMIT")

    def test_hash_chain_verifies(self):
        self.append()
        self.append("docker ps\n")
        result=terminal_audit.verify(self.db)
        self.assertTrue(result["ok"])
        self.assertEqual(result["events"],2)

    def test_audit_detects_tamper(self):
        self.append()
        self.db.execute(
            "UPDATE nexo_terminal_audit SET command_redacted='changed' WHERE id=1")
        self.assertFalse(terminal_audit.verify(self.db)["ok"])


if __name__=="__main__":
    unittest.main()
