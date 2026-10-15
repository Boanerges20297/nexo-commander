"""Initial passkey bootstrap is root-only, one-use and stores no raw token."""
from pathlib import Path
from unittest.mock import patch
import importlib.util
import hashlib
import os
import stat
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location(
    "bootstrap",ROOT/"scripts"/"prepare_nexo_passkey.py")
bootstrap=importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.target=Path(self.tmp.name)/"passkey.env"

    def tearDown(self):
        self.tmp.cleanup()

    def root_owned_test_directory(self):
        # Production requires root-owned /etc/nexo. The isolated suite runs
        # under Docker USER 10001, so mock ONLY this directory's reported UID.
        from types import SimpleNamespace
        original=Path.stat
        parent=self.target.parent
        def fake_stat(path,*args,**kwargs):
            result=original(path,*args,**kwargs)
            if path==parent:
                return SimpleNamespace(st_uid=0,st_mode=result.st_mode)
            return result
        return patch.object(bootstrap.Path,"stat",new=fake_stat)

    def test_root_only_no_overwrite_and_hash_only(self):
        with patch.object(bootstrap.os,"geteuid",return_value=0), \
             self.root_owned_test_directory(), \
             patch.object(bootstrap,"print") as output:
            digest=bootstrap.prepare(self.target)
        self.assertEqual(len(digest),64)
        data=self.target.read_text(encoding="ascii")
        self.assertEqual(data,"NEXO_PASSKEY_BOOTSTRAP_SHA256="+digest+"\n")
        token=output.call_args_list[1].args[0]
        self.assertGreaterEqual(len(token),40)
        self.assertEqual(hashlib.sha256(token.encode("ascii")).hexdigest(),digest)
        self.assertNotIn(token,data)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode),0o600)
        with patch.object(bootstrap.os,"geteuid",return_value=0), \
             self.root_owned_test_directory():
            with self.assertRaises(FileExistsError):
                bootstrap.prepare(self.target)

    def test_non_root_denied(self):
        with patch.object(bootstrap.os,"geteuid",return_value=1000):
            with self.assertRaises(PermissionError):
                bootstrap.prepare(self.target)
        self.assertFalse(self.target.exists())

    def test_link_target_denied(self):
        actual=Path(self.tmp.name)/"other"
        actual.write_text("do not change",encoding="utf-8")
        self.target.symlink_to(actual)
        with patch.object(bootstrap.os,"geteuid",return_value=0), \
             self.root_owned_test_directory():
            with self.assertRaises(FileExistsError):
                bootstrap.prepare(self.target)
        self.assertEqual(actual.read_text(encoding="utf-8"),"do not change")

if __name__=="__main__":
    unittest.main()
