"""Owner-session-bound browser <-> Linux agent <-> root-broker proof bridge.

Opt-in preview only; no process or maintenance executor. Browser never
receives a broker secret. A valid root-broker signature still cannot start
a privileged operation in this release.
"""
import asyncio
from contextlib import closing
import hmac
import os
import sqlite3
import time
import uuid

from device_registry import connection
from file_jobs import queue_and_wait
from passkey_stepup import _exact_plan, _authentication_options, _decode, RP_ID

ENABLED=os.environ.get("NEXO_BROKER_PROOF_ENABLED","no").lower()=="yes"
OWNER_VPS_ID="65c46fdc-405b-449c-aaad-0deb53546a34"
MAX_ACTIVE=3


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_broker_web_ceremonies (
        challenge_id TEXT PRIMARY KEY,
        plan_id TEXT NOT NULL,
        session_hash TEXT NOT NULL,
        expires INTEGER NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0,
        verified_at INTEGER
    )""")
    # Existing installations keep their challenges; no credentials are changed.
    columns={row[1] for row in db.execute(
        "PRAGMA table_info(nexo_broker_web_ceremonies)")}
    if "verified_at" not in columns:
        db.execute("ALTER TABLE nexo_broker_web_ceremonies "
                   "ADD COLUMN verified_at INTEGER")


def _uuid(value):
    try:
        return isinstance(value,str) and str(uuid.UUID(value))==value
    except (TypeError,ValueError):
        return False


async def begin(session_hash,plan_id):
    if not ENABLED:
        return {"error":"Independent broker proof is not enabled"}
    now=int(time.time())
    with closing(connection()) as db:
        init(db)
        plan=_exact_plan(db,plan_id,now)
        if not plan or plan["device_id"]!=OWNER_VPS_ID:
            return {"error":"Expired or unavailable VPS maintenance plan"}
        ids=[row[0] for row in db.execute("""SELECT credential_id
            FROM nexo_passkey_credentials WHERE revoked=0""")]
        if len(ids)!=1:
            return {"error":"Exactly one enrolled owner passkey is required"}
        active=db.execute("""SELECT count(*) FROM nexo_broker_web_ceremonies
           WHERE session_hash=? AND expires>? AND consumed=0""",
           (session_hash,now)).fetchone()[0]
        if active>=MAX_ACTIVE:
            return {"error":"Too many outstanding owner challenges"}
    broker=await asyncio.to_thread(
        queue_and_wait,"broker_prepare","",OWNER_VPS_ID,
        plan_id=plan["plan_id"],broker_device_id=OWNER_VPS_ID,
        requested_operation=plan["operation"],target=plan["target"])
    if not isinstance(broker,dict) or "error" in broker:
        return {"error":broker.get("error","Broker unavailable") if isinstance(broker,dict)
                else "Broker unavailable"}
    try:
        challenge_id=broker["challenge_id"]
        challenge_b64=broker["webauthn_challenge"]
        expires=broker["expires"]
        challenge=_decode(challenge_b64)
        if (not _uuid(challenge_id) or len(challenge)!=32
                or type(expires) is not int or not now<expires<=now+95
                or broker["device_id"]!=OWNER_VPS_ID
                or broker["plan_id"]!=plan["plan_id"]
                or broker["operation"]!=plan["operation"]
                or broker["target"]!=plan["target"]
                or broker["state"]!="preview_only"
                or broker["executable"] is not False):
            raise ValueError("Untrusted broker challenge")
    except (KeyError,ValueError,TypeError,AssertionError):
        return {"error":"Broker challenge did not match the requested plan"}
    with closing(connection()) as db:
        init(db)
        current=_exact_plan(db,plan_id,int(time.time()))
        if not current or current!=plan:
            return {"error":"Plan changed while preparing broker challenge"}
        db.execute("""INSERT INTO nexo_broker_web_ceremonies
            (challenge_id,plan_id,session_hash,expires) VALUES (?,?,?,?)""",
            (challenge_id,plan_id,session_hash,expires))
    options=_authentication_options(challenge=challenge,rp_id=RP_ID,ids=ids)
    return {"challenge_id":challenge_id,"options":options,
            "plan":plan,"expires":expires,"executable":False}


async def complete(session_hash,challenge_id,response):
    if not ENABLED:
        return {"error":"Independent broker proof is not enabled"}
    if not _uuid(challenge_id) or not isinstance(response,dict):
        return {"error":"Invalid independent passkey assertion"}
    now=int(time.time())
    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("""SELECT plan_id,expires FROM nexo_broker_web_ceremonies
            WHERE challenge_id=? AND session_hash=? AND consumed=0
                  AND expires>?""",(challenge_id,session_hash,now)).fetchone()
        if row is None:
            db.execute("ROLLBACK")
            return {"error":"Owner proof expired or already submitted"}
        plan=_exact_plan(db,row[0],now)
        if not plan or plan["device_id"]!=OWNER_VPS_ID:
            db.execute("ROLLBACK")
            return {"error":"Plan changed or expired"}
        db.execute("""UPDATE nexo_broker_web_ceremonies SET consumed=1
                      WHERE challenge_id=?""",(challenge_id,))
        db.execute("COMMIT")
    broker=await asyncio.to_thread(
        queue_and_wait,"broker_prove","",OWNER_VPS_ID,
        challenge_id=challenge_id,response=response)
    if not isinstance(broker,dict) or "error" in broker:
        return {"error":broker.get("error","Broker verification unavailable")
                if isinstance(broker,dict) else "Broker verification unavailable"}
    if (broker.get("signature_valid") is not True
            or broker.get("state")!="signature_verified_preview_only"
            or broker.get("challenge_id")!=challenge_id
            or broker.get("executable") is not False):
        return {"error":"Independent broker did not confirm a non-executable proof"}
    # UX receipt only. This database is NOT a source of privileged authority;
    # the root broker independently owns the signed proof and its counter.
    with closing(connection()) as db:
        init(db)
        saved=db.execute("""UPDATE nexo_broker_web_ceremonies
            SET verified_at=? WHERE challenge_id=? AND session_hash=?
            AND consumed=1 AND verified_at IS NULL""",
            (int(time.time()),challenge_id,session_hash)).rowcount
        if saved!=1:
            return {"error":"Broker verified the signature but UI receipt "
                    "could not be saved","executable":False}
    return {"verified":True,"source":"root-broker",
            "state":"signature_verified_preview_only",
            "executable":False}
