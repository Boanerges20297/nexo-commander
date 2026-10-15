"""Security and storage limits for Desktop/Projetos operations (Windows and Linux)."""
from pathlib import Path
import sys
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"notebook"))
import project_files as files


class ScopedProjectFiles(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.previous_root=files.ROOT
        self.previous_backups=files.BACKUP_ROOT
        self.previous_cap=files.BACKUP_MAX_BYTES
        base=Path(self.tmp.name)
        (base/"Desktop").mkdir()
        files.ROOT=base/"Desktop"/"Projetos"
        files.BACKUP_ROOT=base/"localapp"/"NEXO"/"backups"
        self.root=files.ensure_workspace()
        (self.root/"app").mkdir()
        (self.root/"app"/"main.py").write_text('print("old")\n',encoding="utf-8")
        (self.root/"hello.txt").write_text("protected",encoding="utf-8")
        (self.root/".env").write_text("secret",encoding="utf-8")
    def tearDown(self):
        files.ROOT=self.previous_root
        files.BACKUP_ROOT=self.previous_backups
        files.BACKUP_MAX_BYTES=self.previous_cap
        self.tmp.cleanup()

    def test_scope_and_passwords(self):
        self.assertIn("error",files.read_text("../private.txt"))
        self.assertIn("error",files.read_text(".env"))
        self.assertIn("error",files.read_text("C:/Windows/win.ini"))
        self.assertIn("error",files.read_text("app/../../secret.txt"))
        result=files.list_dir("")
        self.assertEqual(result["root"],"Desktop/Projetos")
        self.assertNotIn(".env",{item["name"] for item in result["items"]})

    def test_write_cas_and_backup(self):
        before=files.read_text("app/main.py")
        hash0=before["sha256"]
        result=files.patch_text("app/main.py",'print("old")','print("new")',hash0)
        self.assertTrue(result.get("ok"),result)
        self.assertEqual((self.root/"app"/"main.py").read_text(encoding="utf-8"),'print("new")\n')
        self.assertIn("error",files.write_text("app/main.py","wrong",hash0))
        self.assertEqual(len(list(files.BACKUP_ROOT.glob("*.bak"))),1)
        self.assertFalse((self.root/"_nexo_backups").exists())
        self.assertEqual(files.cleanup_backups()["count"],1)

    def test_create_and_refuse_existing(self):
        result=files.write_text("app/new.py","print(1)\n","NEW")
        self.assertTrue(result.get("ok"),result)
        self.assertIn("error",files.write_text("app/new.py","print(2)","NEW"))
        self.assertIn("error",files.write_text("secret.py","malicious","NEW"))

    def test_canonical_root_alias_before_saving(self):
        # Simulate Windows' BOANER~3 vs Boanerges spelling difference:
        # ROOT is lexically different but resolves to the very same folder.
        alias=self.root.parent/"alias"
        alias.mkdir()
        files.ROOT=alias/".."/"Projetos"
        digest=files.read_text("app/main.py")["sha256"]
        result=files.patch_text("app/main.py",'"old"','"alias"',digest)
        self.assertTrue(result.get("ok"),result)
        self.assertEqual(result["path"],"app/main.py")
        self.assertEqual(files.cleanup_backups()["count"],1)
        self.assertEqual((self.root/"app"/"main.py").read_text(encoding="utf-8"),
                         'print("alias")\\n'.replace('\\\\n','\\n'))
        self.assertIn("error",files.write_text("../outside.py","bad","NEW"))

    def test_no_more_than_two_backups_per_file(self):
        for i in range(7):
            hash0=files.read_text("app/main.py")["sha256"]
            response=files.write_text("app/main.py",f"print({i})\n",hash0)
            self.assertTrue(response.get("ok"),response)
        backups=list(files.BACKUP_ROOT.glob("*.bak"))
        self.assertEqual(len(backups),2)
        self.assertLessEqual(sum(path.stat().st_size for path in backups),files.BACKUP_MAX_BYTES)

    def test_cleanup_expires_and_preserves_unknown_files(self):
        result=files.patch_text("app/main.py",'"old"','"new"',files.read_text("app/main.py")["sha256"])
        self.assertTrue(result.get("ok"),result)
        backup=next(files.BACKUP_ROOT.glob("*.bak"))
        parts=backup.name.split("_")
        old_stamp=str(int((time.time()-73*3600)*1000))
        expired=backup.with_name(parts[0]+"_"+old_stamp+"_"+parts[2])
        backup.rename(expired)
        personal=files.BACKUP_ROOT/"user-notes.txt"
        personal.write_text("never delete",encoding="utf-8")
        stats=files.cleanup_backups()
        self.assertEqual(stats["count"],0)
        self.assertFalse(expired.exists())
        self.assertEqual(personal.read_text(encoding="utf-8"),"never delete")

    def test_global_disk_cap(self):
        files.BACKUP_MAX_BYTES=100
        for i in range(8):
            filename=f"app/file{i}.txt"
            self.assertTrue(files.write_text(filename,"A"*80,"NEW").get("ok"))
            self.assertTrue(files.write_text(filename,"B"*80,files.read_text(filename)["sha256"]).get("ok"))
        backups=list(files.BACKUP_ROOT.glob("*.bak"))
        self.assertLessEqual(sum(f.stat().st_size for f in backups),100)
        self.assertLessEqual(len(backups),1)

    def test_backup_directory_symlink_refused(self):
        outside=Path(self.tmp.name)/"elsewhere"
        outside.mkdir()
        files.BACKUP_ROOT.parent.mkdir(parents=True,exist_ok=True)
        try:
            files.BACKUP_ROOT.symlink_to(outside,target_is_directory=True)
        except (NotImplementedError,OSError):
            self.skipTest("Windows symlink privilege unavailable")
        before=files.read_text("app/main.py")["sha256"]
        result=files.write_text("app/main.py","change",before)
        self.assertIn("error",result)
        self.assertEqual(files.read_text("app/main.py")["sha256"],before)


if __name__=="__main__":
    unittest.main()
