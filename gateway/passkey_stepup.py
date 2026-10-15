"""NEXO owner passkey enrollment and critical-operation step-up (staging).

Uses py_webauthn for authenticator/attestation/signature validation. Does NOT
issue authorizations, queued jobs, root grants or broker commands. The future
root broker must independently verify owner proof against a pinned root-owned
credential; these Gateway-local records alone are not sufficient.

First enrollment requires both authenticated owner session and a 256-bit,
single-use bootstrap secret generated out-of-band at the VPS console.
"""
import base64
from contextlib import closing
import hashlib
import hmac
import json
import os
import secrets
import time
from urllib.parse import urlsplit
import uuid

from command_audit import digest

REG_TTL=180
AUTH_TTL=90
MAX_BOOTSTRAP_ATTEMPTS=5
MAX_CREDENTIALS=1  # No additional passkey enrollment without prior credential proof
MAX_ACTIVE_CEREMONIES=4
MAX_ASSERTION_BYTES=16384
RP_ID="nexo.neuro-diagnosis.tech"


def _b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode(value):
    if not isinstance(value,str) or not 1<=len(value)<=250:
        raise ValueError("Invalid credential identifier")
    return base64.urlsafe_b64decode(value+"="*(-len(value)%4))


def rp_config():
    origin=os.environ.get("NEXO_PUBLIC_BASE_URL","")
    parsed=urlsplit(origin)
    if (parsed.scheme!="https" or not parsed.hostname
            or parsed.hostname.lower()!=RP_ID
            or parsed.username or parsed.password
            or parsed.path not in ("","/")
            or parsed.query or parsed.fragment or parsed.port not in (None,443)):
        raise ValueError("Passkey enrollment requires a fixed HTTPS origin")
    # RP ID is exact-host, not parent domain: passkeys cannot be scoped to
    # other websites under the same organization's domain.
    return origin.rstrip("/"), parsed.hostname.lower()


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_passkey_bootstrap(
        id INTEGER PRIMARY KEY CHECK(id=1),
        used INTEGER NOT NULL DEFAULT 0,
        attempts INTEGER NOT NULL DEFAULT 0
    )""")
    db.execute("INSERT OR IGNORE INTO nexo_passkey_bootstrap(id) VALUES (1)")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_passkey_credentials(
        credential_id TEXT PRIMARY KEY,
        public_key BLOB NOT NULL,
        sign_count INTEGER NOT NULL DEFAULT 0,
        created INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_passkey_ceremonies(
        ceremony_id TEXT PRIMARY KEY,
        session_hash TEXT NOT NULL,
        kind TEXT NOT NULL CHECK(kind IN ('enroll','stepup')),
        challenge BLOB NOT NULL,
        plan_id TEXT NOT NULL,
        manifest_hash TEXT NOT NULL,
        expires INTEGER NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_passkey_proofs(
        proof_id TEXT PRIMARY KEY,
        plan_id TEXT NOT NULL,
        manifest_hash TEXT NOT NULL,
        credential_id TEXT NOT NULL,
        occurred INTEGER NOT NULL,
        expires INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'preview_verified'
    )""")


def _session(value):
    if not isinstance(value,str) or len(value)!=64:
        raise ValueError("Missing bound owner session")
    int(value,16)
    return value


def _bootstrap_ok(raw):
    expected=os.environ.get("NEXO_PASSKEY_BOOTSTRAP_SHA256","")
    if not isinstance(raw,str) or not 40<=len(raw)<=100:
        return False
    if len(expected)!=64:
        return False
    try:
        bytes.fromhex(expected)
    except ValueError:
        return False
    return hmac.compare_digest(
        hashlib.sha256(raw.encode("utf-8")).hexdigest(),expected.lower())


def _registration_options(*,challenge,rp_id,existing):
    from webauthn import generate_registration_options,options_to_json
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,UserVerificationRequirement,
        ResidentKeyRequirement,PublicKeyCredentialDescriptor)
    opts=generate_registration_options(
        rp_id=rp_id,rp_name="NEXO Commander",
        user_name="owner",user_display_name="Proprietário NEXO",
        user_id=hashlib.sha256(("NEXO-owner:"+rp_id).encode()).digest(),
        challenge=challenge,timeout=REG_TTL*1000,
        authenticator_selection=AuthenticatorSelectionCriteria(
            user_verification=UserVerificationRequirement.REQUIRED,
            resident_key=ResidentKeyRequirement.PREFERRED),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=_decode(x)) for x in existing])
    return json.loads(options_to_json(opts))


def _verify_registration(response,*,challenge,origin,rp_id):
    from webauthn import verify_registration_response
    return verify_registration_response(
        credential=response,expected_challenge=challenge,
        expected_origin=origin,expected_rp_id=rp_id,
        require_user_verification=True)


def _authentication_options(*,challenge,rp_id,ids):
    from webauthn import generate_authentication_options,options_to_json
    from webauthn.helpers.structs import (
        UserVerificationRequirement,PublicKeyCredentialDescriptor)
    opts=generate_authentication_options(
        rp_id=rp_id,challenge=challenge,timeout=AUTH_TTL*1000,
        allow_credentials=[PublicKeyCredentialDescriptor(id=_decode(x))
                           for x in ids],
        user_verification=UserVerificationRequirement.REQUIRED)
    return json.loads(options_to_json(opts))


def _verify_authentication(response,*,challenge,origin,rp_id,public_key,counter):
    from webauthn import verify_authentication_response
    return verify_authentication_response(
        credential=response,expected_challenge=challenge,
        expected_origin=origin,expected_rp_id=rp_id,
        credential_public_key=public_key,
        credential_current_sign_count=counter,
        require_user_verification=True)



def owner_status(db):
    """Owner-session-only state. Never reveal credential IDs or public keys.

    This reports only what the database has actually committed, not whether
    the Android OS showed a successful credential-creation dialog.
    """
    init(db)
    row=db.execute("""SELECT created FROM nexo_passkey_credentials
                      WHERE revoked=0 ORDER BY created ASC LIMIT 1""").fetchone()
    if row is not None:
        return {"enrolled": True, "created_at": row[0], "can_enroll": False}
    bootstrap=db.execute("""SELECT used,attempts
                            FROM nexo_passkey_bootstrap WHERE id=1""").fetchone()
    return {"enrolled": False, "created_at": None,
            "can_enroll": bool(bootstrap and not bootstrap[0]
                               and bootstrap[1]<MAX_BOOTSTRAP_ATTEMPTS)}



def begin_enrollment(db,session_hash,bootstrap_token,now=None):
    origin,rp_id=rp_config()
    _session(session_hash)
    now=int(time.time()) if now is None else now
    init(db)
    db.execute("BEGIN IMMEDIATE")
    db.execute("DELETE FROM nexo_passkey_ceremonies WHERE expires<?",
               (now-86400,))
    count=db.execute("""SELECT count(*) FROM nexo_passkey_ceremonies
          WHERE session_hash=? AND consumed=0 AND expires>?""",
          (session_hash,now)).fetchone()[0]
    if count>=MAX_ACTIVE_CEREMONIES:
        db.execute("ROLLBACK")
        return {"error":"Too many active ceremonies"}
    row=db.execute("SELECT used,attempts FROM nexo_passkey_bootstrap WHERE id=1").fetchone()
    active=db.execute("SELECT count(*) FROM nexo_passkey_credentials WHERE revoked=0").fetchone()[0]
    if active>=MAX_CREDENTIALS or row[0] or row[1]>=MAX_BOOTSTRAP_ATTEMPTS:
        db.execute("ROLLBACK")
        return {"error":"Passkey enrollment unavailable"}
    # Wrong bootstrap tokens count against the owner-only budget; no
    # enrollment can occur with GitHub session alone.
    db.execute("UPDATE nexo_passkey_bootstrap SET attempts=attempts+1 WHERE id=1")
    if not _bootstrap_ok(bootstrap_token):
        db.execute("COMMIT")
        return {"error":"Bootstrap verification refused"}
    challenge=secrets.token_bytes(32)
    cid=str(uuid.uuid4())
    db.execute("""INSERT INTO nexo_passkey_ceremonies
        VALUES (?,?, 'enroll',?, '', '',?,0)""",
        (cid,session_hash,challenge,now+REG_TTL))
    db.execute("COMMIT")
    # Options are created only after the database transaction has committed.
    opts=_registration_options(challenge=challenge,rp_id=rp_id,existing=[])
    return {"ceremony_id":cid,"options":opts,"expires_in":REG_TTL}


def _consume(db,cid,session_hash,kind,now):
    if not isinstance(cid,str):
        return None
    try:
        cid=str(uuid.UUID(cid))
    except ValueError:
        return None
    _session(session_hash)
    init(db)
    db.execute("BEGIN IMMEDIATE")
    row=db.execute("""SELECT challenge,plan_id,manifest_hash
        FROM nexo_passkey_ceremonies
        WHERE ceremony_id=? AND kind=? AND session_hash=?
              AND consumed=0 AND expires>?""",
        (cid,kind,session_hash,now)).fetchone()
    if row is None:
        db.execute("ROLLBACK")
        return None
    db.execute("UPDATE nexo_passkey_ceremonies SET consumed=1 WHERE ceremony_id=?",
               (cid,))
    db.execute("COMMIT")
    return row


def _bounded_response(response):
    if not isinstance(response,dict):
        return False
    try:
        serialized=json.dumps(response,ensure_ascii=True,allow_nan=False)
    except (ValueError,TypeError):
        return False
    return len(serialized.encode("utf-8")) <= MAX_ASSERTION_BYTES


def complete_enrollment(db,session_hash,ceremony_id,response,now=None):
    origin,rp_id=rp_config()
    now=int(time.time()) if now is None else now
    row=_consume(db,ceremony_id,session_hash,"enroll",now)
    if row is None or not _bounded_response(response):
        return {"error":"Enrollment ceremony expired or invalid"}
    try:
        verified=_verify_registration(response,challenge=row[0],
                                      origin=origin,rp_id=rp_id)
        if not verified.user_verified:
            return {"error":"Authenticator user verification required"}
        cid=_b64(verified.credential_id)
        key=verified.credential_public_key
        count=verified.sign_count
        if not isinstance(key,bytes) or not key or type(count) is not int or count<0:
            return {"error":"Invalid credential data"}
    except Exception:
        return {"error":"WebAuthn registration verification failed"}
    db.execute("BEGIN IMMEDIATE")
    init(db)
    active=db.execute("SELECT count(*) FROM nexo_passkey_credentials WHERE revoked=0").fetchone()[0]
    used=db.execute("SELECT used FROM nexo_passkey_bootstrap WHERE id=1").fetchone()[0]
    if active or used:
        db.execute("ROLLBACK")
        return {"error":"Passkey already enrolled"}
    db.execute("""INSERT INTO nexo_passkey_credentials
        (credential_id,public_key,sign_count,created)
        VALUES (?,?,?,?)""",(cid,key,count,now))
    db.execute("UPDATE nexo_passkey_bootstrap SET used=1 WHERE id=1")
    db.execute("COMMIT")
    return {"enrolled":True,"credential_id":cid,
            "note":"Preview-only: broker trust store not yet provisioned"}


def _exact_plan(db,plan_id,now):
    from admin_plans import init as plan_init
    plan_init(db)
    if not isinstance(plan_id,str):
        return None
    try:
        plan_id=str(uuid.UUID(plan_id))
    except ValueError:
        return None
    row=db.execute("""SELECT device_id,task_id,operation,target,description,
        risk,impact,validation,manifest_sha256,expires,state
        FROM nexo_admin_plans WHERE plan_id=?""",(plan_id,)).fetchone()
    if not row or row[-1]!="preview_only" or row[-2]<=now:
        return None
    device,task,operation,target,description,risk,impact,validation,manifest,_,_=row
    recreated=digest({"device_id":device,"task_id":task,"operation":operation,
                      "target":target,"description":description,"risk":risk,
                      "impact":impact,"validation":validation,
                      "executable":False})
    if not hmac.compare_digest(recreated,manifest):
        return None
    return {"plan_id":plan_id,"device_id":device,
            "operation":operation,"target":target,"manifest_sha256":manifest}


def begin_stepup(db,session_hash,plan_id,now=None):
    origin,rp_id=rp_config()
    _session(session_hash)
    now=int(time.time()) if now is None else now
    init(db)
    plan=_exact_plan(db,plan_id,now)
    if not plan:
        return {"error":"Plan missing, expired or modified"}
    ids=[row[0] for row in db.execute(
        "SELECT credential_id FROM nexo_passkey_credentials WHERE revoked=0").fetchall()]
    if not ids:
        return {"error":"No enrolled owner passkey"}
    # HMAC/HASH-derived context + high entropy nonce. Every field of the
    # proposed maintenance action is signed via WebAuthn challenge.
    seed={"kind":"NEXO maintenance preview step-up v1","plan_id":plan["plan_id"],
          "device_id":plan["device_id"],"operation":plan["operation"],
          "target":plan["target"],"manifest_sha256":plan["manifest_sha256"],
          "nonce":_b64(secrets.token_bytes(32))}
    challenge=hashlib.sha256(json.dumps(
        seed,sort_keys=True,separators=(",",":")).encode()).digest()
    ceremony=str(uuid.uuid4())
    db.execute("BEGIN IMMEDIATE")
    db.execute("DELETE FROM nexo_passkey_ceremonies WHERE expires<?",
               (now-86400,))
    active=db.execute("""SELECT count(*) FROM nexo_passkey_ceremonies
        WHERE session_hash=? AND consumed=0 AND expires>?""",
        (session_hash,now)).fetchone()[0]
    if active>=MAX_ACTIVE_CEREMONIES:
        db.execute("ROLLBACK")
        return {"error":"Too many active ceremonies"}
    db.execute("""INSERT INTO nexo_passkey_ceremonies
        VALUES (?,?, 'stepup',?,?,?, ?,0)""",
        (ceremony,session_hash,challenge,plan["plan_id"],
         plan["manifest_sha256"],now+AUTH_TTL))
    db.execute("COMMIT")
    options=_authentication_options(challenge=challenge,rp_id=rp_id,ids=ids)
    return {"ceremony_id":ceremony,"options":options,
            "plan":plan,"expires_in":AUTH_TTL}


def complete_stepup(db,session_hash,ceremony_id,response,now=None):
    origin,rp_id=rp_config()
    now=int(time.time()) if now is None else now
    row=_consume(db,ceremony_id,session_hash,"stepup",now)
    if row is None or not _bounded_response(response):
        return {"error":"Step-up expired or invalid"}
    challenge,plan_id,expected_hash=row
    plan=_exact_plan(db,plan_id,now)
    if not plan or not hmac.compare_digest(plan["manifest_sha256"],expected_hash):
        return {"error":"Plan expired or changed"}
    cid=response.get("id")
    if not isinstance(cid,str):
        return {"error":"Credential ID required"}
    credential=db.execute("""SELECT public_key,sign_count
        FROM nexo_passkey_credentials WHERE credential_id=? AND revoked=0""",
        (cid,)).fetchone()
    if credential is None:
        return {"error":"Unregistered owner authenticator"}
    public_key,old_counter=credential
    try:
        result=_verify_authentication(
            response,challenge=challenge,origin=origin,rp_id=rp_id,
            public_key=public_key,counter=old_counter)
        if not result.user_verified or _b64(result.credential_id)!=cid:
            return {"error":"Authenticator verification required"}
        new_counter=result.new_sign_count
        if type(new_counter) is not int or new_counter<0:
            return {"error":"Invalid signature counter"}
    except Exception:
        return {"error":"WebAuthn assertion failed"}
    db.execute("BEGIN IMMEDIATE")
    # Recheck plan, credential and sign counter while holding writer lock.
    current=_exact_plan(db,plan_id,now)
    db_counter=db.execute("""SELECT sign_count FROM nexo_passkey_credentials
        WHERE credential_id=? AND revoked=0""",(cid,)).fetchone()
    if (not current or current["manifest_sha256"]!=expected_hash or not db_counter
            or db_counter[0]!=old_counter
            or (old_counter>0 and new_counter<=old_counter)):
        db.execute("ROLLBACK")
        return {"error":"Step-up changed or replayed"}
    db.execute("UPDATE nexo_passkey_credentials SET sign_count=? WHERE credential_id=?",
               (new_counter,cid))
    proof_id=str(uuid.uuid4())
    db.execute("""INSERT INTO nexo_passkey_proofs
        VALUES (?,?,?,?,?,?,'preview_verified')""",
        (proof_id,plan_id,expected_hash,cid,now,now+AUTH_TTL))
    db.execute("COMMIT")
    return {"verified":True,"proof_id":proof_id,"plan_id":plan_id,
            "state":"preview_verified","executable":False,
            "notice":"This is NOT a broker authorization or permission to restart"}
