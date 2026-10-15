"""One-time public-key pin, environment and container boundaries."""
import base64
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import pin_nexo_owner_passkey as pin_module
import nexo_owner_proof as trust


class RootPinTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        base=Path(self.tmp.name)
        self.db=base/"devices.sqlite3"
        self.key=base/"owner-passkey.json"
        with sqlite3.connect(self.db) as db:
            db.execute("""CREATE TABLE nexo_passkey_credentials(
                credential_id TEXT,public_key BLOB,revoked INTEGER)""")
            cid=trust.encode64(b"credential-test-id-123456789")
            self.cose=b"test-public-COSE-key"+b"k"*40
            db.execute("INSERT INTO nexo_passkey_credentials VALUES (?,?,0)",
                       (cid,self.cose))
        self.counter=os.geteuid()

    def tearDown(self):
        self.tmp.cleanup()

    def root_parent(self):
        from types import SimpleNamespace
        original=Path.stat
        parent=self.key.parent
        def stat_for(path,*args,**kwargs):
            actual=original(path,*args,**kwargs)
            if path==parent:
                return SimpleNamespace(st_uid=0,st_mode=actual.st_mode)
            return actual
        return patch.object(pin_module.Path,"stat",new=stat_for)

    def test_one_time_explicit_public_key_pin(self):
        with patch.object(pin_module.os,"geteuid",return_value=0), \
             patch.object(pin_module.os,"chown"), \
             self.root_parent(), \
             patch("builtins.input",side_effect=lambda prompt:
                    prompt.split("Type ")[1].split(" to confirm")[0]):
            fingerprint=pin_module.pin(gateway_db=self.db,target=self.key)
        self.assertEqual(len(fingerprint),64)
        self.assertEqual(stat.S_IMODE(self.key.stat().st_mode),0o600)
        pub=self.key.read_text()
        self.assertNotIn("PRIVATE KEY",pub)
        self.assertEqual(fingerprint,hashlib.sha256(
            b"credential-test-id-123456789"+b"\0"+self.cose).hexdigest())
        # The trust file isn't a permission to run anything: only a root
        # owner credential; no command, grant, or executable flag is stored.
        self.assertNotIn("execute",pub)
        self.assertNotIn("docker.restart",pub)
        with patch.object(pin_module.os,"geteuid",return_value=0), self.root_parent():
            with self.assertRaises(FileExistsError):
                pin_module.pin(gateway_db=self.db,target=self.key)

    def test_owner_must_confirm_fingerprint(self):
        with patch.object(pin_module.os,"geteuid",return_value=0), \
             self.root_parent(),patch("builtins.input",return_value="NO"):
            with self.assertRaises(RuntimeError):
                pin_module.pin(gateway_db=self.db,target=self.key)
        self.assertFalse(self.key.exists())

    def test_nonroot_cannot_pin(self):
        with patch.object(pin_module.os,"geteuid",return_value=1001):
            with self.assertRaises(PermissionError):
                pin_module.pin(gateway_db=self.db,target=self.key)

    def test_multiple_active_credentials_refused(self):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO nexo_passkey_credentials VALUES (?,?,0)",
                       (trust.encode64(b"duplicate-test-id-234"),b"pub"))
        with patch.object(pin_module.os,"geteuid",return_value=0), self.root_parent():
            with self.assertRaises(RuntimeError):
                pin_module.pin(gateway_db=self.db,target=self.key)

    def test_runtime_compose_does_not_expose_docker_or_network(self):
        compose=(ROOT/"compose.maintenance-proof.yaml").read_text()
        self.assertIn('network_mode: "none"',compose)
        self.assertIn("cap_drop: [ALL]",compose)
        self.assertIn("read_only: true",compose)
        self.assertIn("create_host_path: false",compose)
        self.assertIn('traefik.enable: "false"',compose)
        self.assertNotIn("/var/run/docker.sock",compose)
        self.assertNotIn("privileged: true",compose)


if __name__=="__main__":
    unittest.main()
