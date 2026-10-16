"""Isolated fail-closed checks for the not-deployed read-only executor."""
import os
import base64
import hashlib
import secrets
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import Mock, patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import nexo_readonly_exec as readonly
import nexo_plan_origin as origin


class ScopedExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.db=sqlite3.connect(str(Path(self.tmp.name)/"isolated.sqlite"),
                                isolation_level=None)
        self.db.execute("""CREATE TABLE nexo_maintenance_owner_counter
            (id INTEGER PRIMARY KEY,credential_sha256 TEXT,sign_count INTEGER)""")
        self.plan=str(uuid.uuid4())
        self.device=readonly.OWNER_VPS_ID
        self.env=patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"yes"})
        self.env.start()
        self.now=int(time.time())
        self.origin_private=Ed25519PrivateKey.generate()
        self.origin_public=self.origin_private.public_key()
        self.good_proof={"verified":True,"credential_sha256":"b"*64,"sign_count":4}
        self.verifier=Mock(return_value=self.good_proof)
        self.runner=Mock(return_value=" M docs/notes.md\n")

    def tearDown(self):
        self.env.stop()
        self.db.close()
        self.tmp.cleanup()

    def signed_origin(self, *, plan_id=None, now=None, manifest=None):
        issued=self.now if now is None else now
        enc=lambda raw:base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        claims={"purpose":origin.PURPOSE,"issuer":origin.ISSUER,
                "plan_id":self.plan if plan_id is None else plan_id,
                "task_id":"readonly-test-123","device_id":readonly.OWNER_VPS_ID,
                "operation":"git.status","target":"nexo-commander",
                "issued_at":issued,"expires_at":issued+85,
                "nonce":enc(secrets.token_bytes(32)),
                "description_sha256":hashlib.sha256(b"Read status").hexdigest(),
                "plan_manifest_sha256":manifest or "f"*64}
        return {"claims":claims,"signature":enc(
            self.origin_private.sign(origin.canonical(claims)))}

    def prepare(self, **kwargs):
        args=dict(plan_id=self.plan,device_id=self.device,
                  operation="git.status",target="nexo-commander",now=self.now)
        args.update(kwargs)
        args.setdefault("origin_envelope",self.signed_origin(
            plan_id=args["plan_id"],now=args["now"]))
        args.setdefault("trusted_plan_key",self.origin_public)
        return readonly.prepare(self.db,**args)

    def finish(self, challenge_id, response=None, **kwargs):
        args=dict(kwargs)
        args.setdefault("origin_envelope",self.signed_origin(
            now=args.get("now",self.now)))
        args.setdefault("trusted_plan_key",self.origin_public)
        return readonly.complete(self.db,challenge_id,
             {"id":"fake-test-assertion"} if response is None else response,
             verifier=self.verifier,runner=self.runner,**args)

    def test_disabled_by_default_and_unsigned_execute_always_blocked(self):
        with patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"no"}):
            self.assertIn("error",self.prepare())
            self.assertIn("error",self.finish(str(uuid.uuid4())))
        with self.assertRaises(PermissionError):
            readonly.execute(plan_id=self.plan,user_approved=True)
        self.runner.assert_not_called()

    def test_allowlist_rejects_all_write_or_restart_requests(self):
        refused=[("git.fetch","nexo-commander"),("git.status","other"),
                 ("docker.restart","nexo-gateway"),
                 ("systemd.restart","nexo-linux-agent.service"),
                 ("git.status","nexo-commander; touch /tmp/file")]
        for op,target in refused:
            self.assertIn("error",self.prepare(operation=op,target=target))
        self.assertIn("error",self.prepare(plan_id="bad"))
        self.assertIn("error",self.prepare(device_id="bad"))
        self.assertIn("error",self.prepare(device_id=str(uuid.uuid4())))
        self.assertIn("error",self.prepare(now=-1))
        readonly.init(self.db)
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM nexo_readonly_exec").fetchone()[0],0)

    def test_fresh_domain_separated_challenge_and_strict_once_only(self):
        a=self.prepare()
        self.assertEqual(a["intent"],"read_only_execution")
        self.assertFalse(a["executable"])
        self.assertEqual(a["operation"],"git.status")
        self.assertEqual(a["expires"],self.now+90)
        self.assertIn("error",self.prepare())
        result=self.finish(a["challenge_id"])
        self.assertEqual(result["state"],"succeeded")
        self.assertEqual(result["output"]," M docs/notes.md\n")
        self.assertFalse(result["modified"])
        self.assertEqual(self.runner.call_count,1)
        self.assertEqual(len(self.verifier.call_args.kwargs["challenge"]),32)
        self.assertEqual(self.verifier.call_args.kwargs["sign_count"],0)
        self.assertIn("error",self.finish(a["challenge_id"]))
        self.assertEqual(self.runner.call_count,1)
        readonly.verify_audit(self.db)
        phases=[r[0] for r in self.db.execute(
            "SELECT event FROM nexo_readonly_audit ORDER BY sequence")]
        self.assertEqual(phases,
            ["prepared","verifying","executing","succeeded"])

    def test_cannot_use_old_preview_identity_or_expired_challenge(self):
        self.assertIn("error",self.finish(str(uuid.uuid4())))
        a=self.prepare()
        self.assertIn("error",self.finish(a["challenge_id"],
                             now=self.now+91))
        self.runner.assert_not_called()
        self.assertEqual(self.db.execute(
            "SELECT state FROM nexo_readonly_exec").fetchone()[0],"prepared")

    def test_invalid_crypto_consumes_challenge_and_never_runs(self):
        a=self.prepare()
        self.verifier.side_effect=PermissionError("wrong authenticator")
        result=self.finish(a["challenge_id"])
        self.assertIn("error",result)
        self.assertFalse(result["executed"])
        self.assertEqual(self.db.execute(
            "SELECT state FROM nexo_readonly_exec").fetchone()[0],"denied")
        self.assertIn("error",self.finish(a["challenge_id"]))
        self.runner.assert_not_called()

    def test_foreign_credential_is_denied_even_if_signature_claims_valid(self):
        readonly.init(self.db)
        self.db.execute("INSERT INTO nexo_maintenance_owner_counter VALUES(1,?,?)",
                        ("a"*64,3))
        a=self.prepare()
        self.assertIn("error",self.finish(a["challenge_id"]))
        self.assertEqual(self.verifier.call_args.kwargs["sign_count"],3)
        self.assertEqual(self.db.execute(
            "SELECT sign_count FROM nexo_maintenance_owner_counter").fetchone()[0],3)
        self.runner.assert_not_called()

    def test_corrupt_audit_prevents_execution(self):
        a=self.prepare()
        self.db.execute("UPDATE nexo_readonly_audit SET event='forged' WHERE sequence=1")
        with self.assertRaises(PermissionError):
            self.finish(a["challenge_id"])
        self.runner.assert_not_called()

    def test_runner_failure_is_consumed_not_replayed(self):
        a=self.prepare()
        self.runner.side_effect=RuntimeError("readonly check failed")
        result=self.finish(a["challenge_id"])
        self.assertIn("error",result)
        self.assertTrue(result["executed"])
        self.assertEqual(self.db.execute(
            "SELECT state FROM nexo_readonly_exec").fetchone()[0],"failed")
        self.assertIn("error",self.finish(a["challenge_id"]))
        self.assertEqual(self.runner.call_count,1)

    def test_false_verified_flag_cannot_run(self):
        a=self.prepare()
        self.verifier.return_value={"verified":False,
                                    "credential_sha256":"b"*64,
                                    "sign_count":4}
        result=self.finish(a["challenge_id"])
        self.assertIn("error",result)
        self.assertFalse(result["executed"])
        self.runner.assert_not_called()

    def test_missing_or_forged_gateway_origin_never_prepares(self):
        unsigned=self.prepare(origin_envelope=None)
        self.assertIn("error",unsigned)
        forged=self.signed_origin()
        forged["claims"]["operation"]="git.fetch"
        self.assertIn("error",self.prepare(origin_envelope=forged))
        self.assertFalse(self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='nexo_readonly_exec'").fetchone())
        self.runner.assert_not_called()

    def test_fresh_signed_origin_required_again_before_completion(self):
        plan=self.prepare()
        result=self.finish(plan["challenge_id"],origin_envelope=None)
        self.assertIn("error",result)
        self.assertIs(result["executed"],False)
        self.assertEqual(self.db.execute(
            "SELECT state FROM nexo_readonly_exec").fetchone()[0],"prepared")
        self.runner.assert_not_called()

    def test_signed_plan_manifest_change_rejected(self):
        plan=self.prepare()
        wrong=self.signed_origin(manifest="e"*64)
        denied=self.finish(plan["challenge_id"],origin_envelope=wrong)
        self.assertIn("error",denied)
        self.assertIs(denied["executed"],False)
        self.runner.assert_not_called()

    def test_stale_gateway_plan_lease_rejected(self):
        plan=self.prepare()
        stale=self.signed_origin(now=self.now)
        result=self.finish(plan["challenge_id"],
                           origin_envelope=stale,now=self.now+20)
        self.assertIn("error",result)
        self.assertIs(result["executed"],False)
        self.runner.assert_not_called()

    def test_repeated_begin_attestation_never_completes(self):
        first=self.signed_origin()
        plan=self.prepare(origin_envelope=first)
        denied=self.finish(plan["challenge_id"],origin_envelope=first)
        self.assertIn("error",denied)
        self.assertFalse(denied["executed"])
        self.runner.assert_not_called()

    def test_false_plan_key_cannot_sign_status(self):
        plan=self.prepare()
        foreign=Ed25519PrivateKey.generate().public_key()
        result=self.finish(plan["challenge_id"],trusted_plan_key=foreign)
        self.assertIn("error",result)
        self.assertIs(result["executed"],False)
        self.runner.assert_not_called()

    def test_lease_expiring_during_owner_verification_never_runs(self):
        plan=self.prepare()
        attestation=self.signed_origin(now=self.now)
        clock=[self.now]

        def delayed_owner_verification(**_kwargs):
            # Delay AFTER the signature was initially accepted and
            # BEFORE transitioning the challenge to execution.
            clock[0]=self.now+readonly.ORIGIN_MAX_AGE+1
            return self.good_proof

        self.verifier.side_effect=delayed_owner_verification
        with patch.object(readonly.time,"time",side_effect=lambda:clock[0]):
            result=self.finish(plan["challenge_id"],now=self.now,
                               origin_envelope=attestation)
        self.assertIn("error",result)
        self.assertIs(result["executed"],False)
        self.assertEqual(self.db.execute(
            "SELECT state FROM nexo_readonly_exec").fetchone()[0],"denied")
        self.runner.assert_not_called()

    def test_future_dated_plan_origin_is_denied_at_prepare(self):
        envelope=self.signed_origin(now=self.now+3)
        self.assertIn("error",self.prepare(origin_envelope=envelope))
        self.runner.assert_not_called()

    def test_runner_fixed_argv_env_timeout_and_no_shell(self):
        completed=Mock(returncode=0,stdout=b" M docs/readme.md\n",
                       stderr=b"")
        with patch.object(readonly.subprocess,"run",return_value=completed) as run:
            output=readonly.run_git_status()
        self.assertEqual(output," M docs/readme.md\n")
        args,kwargs=run.call_args
        self.assertEqual(args[0][0],"/usr/bin/git")
        self.assertEqual(args[0][-4:],
            ["--no-optional-locks","status","--porcelain=v1","--untracked-files=no"])
        self.assertEqual(args[0][args[0].index("-C")+1],"/opt/nexo-commander")
        self.assertIs(kwargs["shell"],False)
        self.assertFalse(kwargs["check"])
        self.assertEqual(kwargs["timeout"],5)
        self.assertEqual(kwargs["env"]["GIT_OPTIONAL_LOCKS"],"0")
        self.assertNotIn("GIT_SSH_COMMAND",kwargs["env"])


if __name__=="__main__":
    unittest.main()
