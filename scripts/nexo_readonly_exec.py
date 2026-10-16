"""Experimental, fail-closed NEXO read-only owner-authorized runner.

NOT imported by the deployed broker and NOT connected to its IPC routes.
Fresh, domain-separated WebAuthn required; old preview proofs are useless.
First and only permitted command: inspect NEXO's Git status, never fetch.
"""
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import time
import uuid
from pathlib import Path

from nexo_owner_proof import PINNED_KEY, decode64, encode64, verify_assertion
import nexo_plan_origin as plan_origin

PURPOSE = "NEXO read-only execution intent v1"
SCOPE = ("git.status", "nexo-commander")
OWNER_VPS_ID = "65c46fdc-405b-449c-aaad-0deb53546a34"
REPO = Path("/opt/nexo-commander")
TTL = 90
ORIGIN_KEY = Path('/etc/nexo/gateway-plan-origin.pub')
ORIGIN_MAX_AGE = 10


def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def _uuid(v):
    try:
        return isinstance(v, str) and str(uuid.UUID(v)) == v
    except (ValueError, TypeError):
        return False


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_readonly_exec (
        challenge_id TEXT PRIMARY KEY,
        plan_id TEXT UNIQUE NOT NULL,
        device_id TEXT NOT NULL,
        operation TEXT NOT NULL CHECK(operation='git.status'),
        target TEXT NOT NULL CHECK(target='nexo-commander'),
        challenge TEXT NOT NULL,
        manifest_sha256 TEXT NOT NULL,
        origin_manifest_sha256 TEXT NOT NULL,
        origin_nonce TEXT NOT NULL,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL,
        state TEXT NOT NULL CHECK(state IN
          ('prepared','verifying','executing','succeeded','denied','failed'))
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_readonly_audit (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        created INTEGER NOT NULL,
        challenge_id TEXT NOT NULL,
        event TEXT NOT NULL,
        previous_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL
    )""")


def verify_audit(db):
    previous = "0" * 64
    for seq, created, cid, event, stored_previous, event_hash in db.execute(
        """SELECT sequence,created,challenge_id,event,previous_hash,event_hash
           FROM nexo_readonly_audit ORDER BY sequence"""):
        message = canonical({"sequence": seq, "created": created,
                             "challenge_id": cid, "event": event})
        digest = hashlib.sha256(previous.encode("ascii") + message).hexdigest()
        if stored_previous != previous or event_hash != digest:
            raise PermissionError("Readonly execution audit chain corrupted")
        previous = digest


def _audit(db, cid, event, now):
    verify_audit(db)
    tail = db.execute("""SELECT sequence,event_hash FROM nexo_readonly_audit
                         ORDER BY sequence DESC LIMIT 1""").fetchone()
    seq = tail[0] + 1 if tail else 1
    previous = tail[1] if tail else "0" * 64
    record = canonical({"sequence": seq, "created": now,
                        "challenge_id": cid, "event": event})
    digest = hashlib.sha256(previous.encode("ascii") + record).hexdigest()
    db.execute("""INSERT INTO nexo_readonly_audit
        (sequence,created,challenge_id,event,previous_hash,event_hash)
        VALUES (?,?,?,?,?,?)""", (seq, now, cid, event, previous, digest))


def _enabled():
    # Safety interlock even if a future caller accidentally imports this file.
    return os.environ.get("NEXO_READONLY_EXEC_ENABLED", "no") == "yes"


def prepare(db, *, plan_id, device_id, operation, target,
            origin_envelope=None, trusted_plan_key=ORIGIN_KEY, now=None):
    if not _enabled():
        return {"error": "Read-only executor is disabled"}
    if (not _uuid(plan_id) or device_id != OWNER_VPS_ID
            or (operation, target) != SCOPE):
        return {"error": "Read-only scope refused"}
    now = int(time.time()) if now is None else now
    if type(now) is not int or now < 0:
        return {"error": "Invalid clock"}
    try:
        origin=plan_origin.verify_origin(
            origin_envelope,trusted_key=trusted_plan_key,now=now)
        claims=origin_envelope["claims"]
        if (origin.get("origin_verified") is not True
                or origin.get("executable") is not False
                or origin["plan_id"]!=plan_id
                or origin["device_id"]!=device_id
                or (origin["operation"],origin["target"])!=SCOPE
                or claims["issued_at"]>now
                or now-claims["issued_at"]>ORIGIN_MAX_AGE):
            raise PermissionError("Unsigned or stale Gateway plan")
    except Exception:
        return {"error":"Gateway-signed read-only plan required"}
    init(db)
    db.execute("BEGIN IMMEDIATE")
    try:
        verify_audit(db)
        if db.execute("SELECT 1 FROM nexo_readonly_exec WHERE plan_id=?",
                      (plan_id,)).fetchone():
            db.execute("ROLLBACK")
            return {"error": "Plan already challenged"}
        challenge_id = str(uuid.uuid4())
        nonce = secrets.token_urlsafe(32)
        expires = now + TTL
        manifest = {"purpose": PURPOSE, "challenge_id": challenge_id,
                    "plan_id": plan_id, "device_id": device_id,
                    "operation": operation, "target": target,
                    "expires": expires, "nonce": nonce,
                    "origin_manifest_sha256":origin["manifest_sha256"]}
        raw = hashlib.sha256(canonical(manifest)).digest()
        digest = hashlib.sha256(canonical(manifest)).hexdigest()
        db.execute("""INSERT INTO nexo_readonly_exec
            (challenge_id,plan_id,device_id,operation,target,
             challenge,manifest_sha256,origin_manifest_sha256,origin_nonce,
             created,expires,state)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,'prepared')""",
                   (challenge_id,plan_id,device_id,operation,target,
                    encode64(raw),digest,origin["manifest_sha256"],
                    claims["nonce"],now,expires))
        _audit(db, challenge_id, "prepared", now)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    return {"challenge_id": challenge_id, "plan_id": plan_id,
            "operation": operation, "target": target,
            "webauthn_challenge": encode64(raw), "expires": expires,
            "intent": "read_only_execution", "executable": False}


def run_git_status():
    """No shell, no network, no variable arguments, no other repositories.

    A future deployment MUST mount the repo read-only and use a no-network,
    no-capabilities container. No Docker socket, credentials or network mounts.
    """
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": "/tmp",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0",
           "GIT_EXTERNAL_DIFF": "", "GIT_NO_REPLACE_OBJECTS": "1"}
    args = ["/usr/bin/git", "-c", "core.fsmonitor=false",
            "-c", "core.hooksPath=/dev/null", "-C", str(REPO),
            "--no-optional-locks", "status", "--porcelain=v1",
            "--untracked-files=no"]
    result = subprocess.run(args, env=env, shell=False,
                            capture_output=True, timeout=5, check=False)
    if result.returncode:
        raise RuntimeError("Read-only Git status failed")
    # Only short, bounded text returns to the requester.
    return result.stdout[:4096].decode("utf-8", "replace")


def complete(db, challenge_id, response, *, now=None,
             trusted_path=PINNED_KEY, expected_uid=0,
             origin_envelope=None, trusted_plan_key=ORIGIN_KEY,
             verifier=None, runner=None):
    if not _enabled():
        return {"error": "Read-only executor is disabled"}
    if not _uuid(challenge_id) or not isinstance(response, dict):
        return {"error": "Invalid owner assertion"}
    now = int(time.time()) if now is None else now
    if type(now) is not int or now < 0:
        return {"error": "Invalid clock"}
    try:
        if len(canonical(response)) > 12000:
            return {"error": "Oversized assertion"}
        origin=plan_origin.verify_origin(
            origin_envelope,trusted_key=trusted_plan_key,now=now)
        issued=origin_envelope["claims"]["issued_at"]
        if (origin.get("origin_verified") is not True
                or origin.get("executable") is not False
                or issued>now or now-issued>ORIGIN_MAX_AGE):
            raise PermissionError("Gateway plan status not freshly attested")
    except Exception:
        return {"error":"Fresh signed Gateway plan status required",
                "executed":False}
    init(db)
    db.execute("BEGIN IMMEDIATE")
    try:
        verify_audit(db)
        record = db.execute("""SELECT challenge,expires,state,operation,target,
            plan_id,origin_manifest_sha256,origin_nonce,created
            FROM nexo_readonly_exec WHERE challenge_id=?""",
                            (challenge_id,)).fetchone()
        if (not record or record[1]<=now or record[2]!="prepared"
                or tuple(record[3:5])!=SCOPE
                or origin["plan_id"]!=record[5]
                or origin["manifest_sha256"]!=record[6]
                or origin_envelope["claims"]["nonce"]==record[7]
                or issued<record[8]):
            db.execute("ROLLBACK")
            return {"error":"Challenge missing, expired or plan no longer valid",
                    "executed":False}
        db.execute("""UPDATE nexo_readonly_exec SET state='verifying'
            WHERE challenge_id=?""", (challenge_id,))
        # Share the owner's signature counter with the existing root broker.
        pinned = db.execute("""SELECT credential_sha256,sign_count
            FROM nexo_maintenance_owner_counter WHERE id=1""").fetchone()
        _audit(db, challenge_id, "verifying", now)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    try:
        proof = (verifier or verify_assertion)(
            response=response, challenge=decode64(record[0], maximum=100),
            trusted_path=trusted_path, expected_uid=expected_uid,
            sign_count=pinned[1] if pinned else 0)
        if proof.get("verified") is not True:
            raise PermissionError("Authenticator did not verify the signature")
        if pinned and proof["credential_sha256"] != pinned[0]:
            raise PermissionError("Unexpected credential rotation")
    except Exception:
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("""UPDATE nexo_readonly_exec SET state='denied'
                WHERE challenge_id=? AND state='verifying'""",(challenge_id,))
            _audit(db, challenge_id, "denied", int(time.time()))
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        return {"error": "Owner signature refused", "executed": False}
    db.execute("BEGIN IMMEDIATE")
    try:
        verify_audit(db)
        current = db.execute("""SELECT credential_sha256,sign_count
            FROM nexo_maintenance_owner_counter WHERE id=1""").fetchone()
        state = db.execute("""SELECT state,expires FROM nexo_readonly_exec
            WHERE challenge_id=?""", (challenge_id,)).fetchone()
        clock=int(time.time())
        if (current != pinned or state != ("verifying", record[1])
                or record[1]<=clock
                or clock<issued or clock-issued>ORIGIN_MAX_AGE
                or origin_envelope["claims"]["expires_at"]<=clock):
            db.execute("""UPDATE nexo_readonly_exec SET state='denied'
                WHERE challenge_id=? AND state='verifying'""", (challenge_id,))
            _audit(db, challenge_id, "denied", int(time.time()))
            db.execute("COMMIT")
            return {"error": "Challenge changed or expired", "executed": False}
        if current is None:
            db.execute("""INSERT INTO nexo_maintenance_owner_counter
                (id,credential_sha256,sign_count) VALUES (1,?,?)""",
                (proof["credential_sha256"], proof["sign_count"]))
        else:
            db.execute("""UPDATE nexo_maintenance_owner_counter
                SET sign_count=? WHERE id=1""", (proof["sign_count"],))
        # Irrevocably consume BEFORE executing; crashes cannot cause retries.
        db.execute("""UPDATE nexo_readonly_exec SET state='executing'
            WHERE challenge_id=? AND state='verifying'""", (challenge_id,))
        _audit(db, challenge_id, "executing", int(time.time()))
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    try:
        output = (runner or run_git_status)()
        if not isinstance(output, str):
            raise ValueError("Invalid runner result")
        output = output[:4096]
        success = True
    except Exception:
        output = ""
        success = False
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("""UPDATE nexo_readonly_exec SET state=?
            WHERE challenge_id=? AND state='executing'""",
            ("succeeded" if success else "failed", challenge_id))
        _audit(db, challenge_id, "succeeded" if success else "failed",
               int(time.time()))
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    if not success:
        return {"error": "Read-only check failed", "executed": True,
                "modified": False}
    return {"state": "succeeded", "executed": True,
            "modified": False, "operation": "git.status",
            "target": "nexo-commander", "output": output}


def execute(*_args, **_kwargs):
    raise PermissionError("Never accept unsigned or unscoped execution calls")
