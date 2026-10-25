"""Regressions: dev-server starts must use the NEXO one-use owner approval."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"gateway"))
import terminal_policy
class QaTerminalApprovalTests(unittest.TestCase):
    def test_django_runserver_is_critical(self):
        for command in (
            "python manage.py runserver 127.0.0.1:8873 --settings=config.settings.test",
            ".\\.venv\\Scripts\\python.exe manage.py runserver 127.0.0.1:8873 --noreload",
            "Set-Location C:\\Work; python manage.py runserver 127.0.0.1:8873",
        ):
            with self.subTest(command=command):
                self.assertEqual(terminal_policy.classify(command)["risk"],"critical")
    def test_spawn_process_is_critical(self):
        for command in (
            'Start-Process -FilePath "python.exe" -ArgumentList "manage.py","runserver"',
            'Write-Output ready; Start-Process -FilePath python.exe',
        ):
            with self.subTest(command=command):
                self.assertEqual(terminal_policy.classify(command)["risk"],"critical")
    def test_git_worktree_flags_do_not_bypass_owner_approval(self):
        commands = (
            ("git -C $r commit -m 'validacao'","critical"),
            ("git -C $r push -u origin feat/qa-server-approval","critical"),
            ("git -C 'C:\\Program Files\\Repo' merge main","critical"),
            ("git -C $r reset --hard HEAD","destructive"),
            ("git -C $r push --force origin main","destructive"),
            ("git -C $r status --short","normal"),
        )
        for command, expected in commands:
            with self.subTest(command=command):
                self.assertEqual(terminal_policy.classify(command)["risk"],expected)

    def test_diagnostics_remain_normal(self):
        for command in (
            "python manage.py check --settings=config.settings.test",
            "python manage.py test tests.test_voices_visual_v2 --settings=config.settings.test",
            "git status --short",
        ):
            with self.subTest(command=command):
                self.assertEqual(terminal_policy.classify(command)["risk"],"normal")
if __name__=="__main__":
    unittest.main()