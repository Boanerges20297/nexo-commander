"""Regression tests for isolated VPS writes (no VPS access required)."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("workspace", Path(__file__).resolve().parents[1] / "scripts" / "nexo_linux_workspace.py")
workspace = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(workspace)

class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.previous = workspace.ROOT
        workspace.ROOT = Path(self.tmp.name)
    def tearDown(self):
        workspace.ROOT = self.previous
        self.tmp.cleanup()
    def test_create_and_cas(self):
        result = workspace.write_text("probe.txt", "hello", "NEW")
        self.assertTrue(result["ok"])
        with self.assertRaisesRegex(ValueError, "SHA-256 conflict"):
            workspace.write_text("probe.txt", "bad", "NEW")
        result = workspace.write_text("probe.txt", "updated", hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(result["bytes"], 7)
    def test_escape_and_symlink(self):
        for path in ("../escape", "/absolute", ".hidden", "a/../b"):
            with self.assertRaises(ValueError):
                workspace.write_text(path, "x", "NEW")
        (Path(self.tmp.name) / "link").symlink_to("/tmp")
        with self.assertRaises(ValueError):
            workspace.write_text("link/escape", "x", "NEW")
    def test_no_implicit_directories(self):
        with self.assertRaisesRegex(ValueError, "Parent directory missing"):
            workspace.write_text("missing/a", "x", "NEW")
    def test_size_limit(self):
        with self.assertRaisesRegex(ValueError, "Content too large"):
            workspace.write_text("big", "x" * 65537, "NEW")

if __name__ == "__main__":
    unittest.main()
