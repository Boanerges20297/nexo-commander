"""End-to-end Linux workspace operation tests without a running gateway."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import nexo_linux_workspace as workspace
import nexo_linux_agent as agent

class LinuxWorkspaceIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original = workspace.ROOT
        workspace.ROOT = Path(self.temp.name)
    def tearDown(self):
        workspace.ROOT = self.original
        self.temp.cleanup()
    def test_create_read_patch_with_backup(self):
        created = agent.handle({"operation": "write_text", "path": "workspace/note.txt",
                                "content": "first", "expected_sha256": "NEW"})
        self.assertTrue(created["ok"])
        read = agent.handle({"operation": "read_text", "path": "workspace/note.txt"})
        self.assertEqual(read["content"], "first")
        patched = agent.handle({"operation": "patch_text", "path": "workspace/note.txt",
                                "find": "first", "replace": "second",
                                "expected_sha256": read["sha256"]})
        self.assertTrue(patched["ok"])
        self.assertEqual(agent.handle({"operation": "read_text",
                                       "path": "workspace/note.txt"})["content"], "second")
        backups = list((workspace.ROOT / ".nexo-backups").glob("*.bak"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), b"first")
    def test_reject_writes_to_production_tree(self):
        for path in ("gateway/server.py", "README.md", "scripts/agent.py"):
            with self.assertRaises(ValueError):
                agent.handle({"operation": "write_text", "path": path,
                              "content": "bad", "expected_sha256": "NEW"})
    def test_list_workspace_and_keep_two_backups(self):
        current = workspace.write_text("v.txt", "0", "NEW")
        for number in ("1", "2", "3"):
            current = workspace.write_text("v.txt", number, current["sha256"])
        listing = agent.handle({"operation": "list_dir", "path": "workspace"})
        self.assertTrue(any(e["name"] == "v.txt" for e in listing["entries"]))
        self.assertEqual(len(list((workspace.ROOT / ".nexo-backups").glob("*.bak"))), 2)

if __name__ == "__main__":
    unittest.main()
