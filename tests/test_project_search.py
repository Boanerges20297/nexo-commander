"""NEXO filename search: scope, redaction, symlinks and bounds."""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"notebook"))
import project_files as files
import project_search

class SearchSafety(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.old=files.ROOT
        base=Path(self.temp.name)
        (base/"Desktop").mkdir()
        files.ROOT=base/"Desktop"/"Projetos"
        self.root=files.ensure_workspace()
        (self.root/"app").mkdir()
        (self.root/"app"/"module_search.py").write_text("x=1")
        (self.root/"app"/"module_extra.txt").write_text("x=1")
        (self.root/"app"/"module_password.txt").write_text("secret")
        (self.root/".git").mkdir()
        (self.root/".git"/"module_hidden.py").write_text("secret")
        (self.root/"images").mkdir()
        (self.root/"images"/"module.png").write_bytes(b"binary")
        (self.root/"SecretModule").mkdir()
    def tearDown(self):
        files.ROOT=self.old
        self.temp.cleanup()

    def test_finds_only_authorized_paths(self):
        response=project_search.search_names("module")
        self.assertEqual({i["path"] for i in response["items"]},
                         {"app/module_search.py", "app/module_extra.txt"})
        self.assertEqual(response["root"],"Desktop/Projetos")

    def test_limits_and_validation(self):
        self.assertEqual(len(project_search.search_names("module",limit=1)["items"]),1)
        self.assertTrue(project_search.search_names("module",limit=1)["limited"])
        for q in ("", "a", "../", "\\", None):
            self.assertIn("error",project_search.search_names(q))
        self.assertIn("error",project_search.search_names("module",limit=100))
        self.assertIn("error",project_search.search_names("module",path="../outside"))
        self.assertIn("error",project_search.search_names("module",path="app/module_search.py"))

    def test_symlink_disallowed(self):
        other=Path(self.temp.name)/"outside"
        other.mkdir()
        (other/"module_leak.txt").write_text("should not see")
        link=self.root/"external"
        try:
            link.symlink_to(other,target_is_directory=True)
        except (NotImplementedError,OSError):
            self.skipTest("Symlink privilege not enabled")
        results=project_search.search_names("module")
        self.assertFalse(any("external" in i["path"] for i in results["items"]))

if __name__=="__main__":
    unittest.main()
