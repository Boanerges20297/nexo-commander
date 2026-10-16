"""Opt-in WebAuthn -> independent broker bridge for read-only Git status.

This module cannot issue broad commands. The broker remains the independent
authority for fresh owner signature and signed Gateway plan, and its default
production config continues to disable read-only execution.
"""
import asyncio
from contextlib import closing
import json
import os
import sqlite3
import time
import uuid

from device_registry import connection
from file_jobs import queue_and_wait
from passkey_stepup import _exact_plan, _authentication_options, _decode, RP_ID
from broker_passkey_bridge import OWNER_VPS_ID
import nexo_plan_signer as plan_signer

ENABLED=os.environ.get("NEXO_READONLY_EXEC_ENABLED","no")=="yes"
SCOPE=("git.status","nexo-commander")
MAX_ACTIVE=2


def _uuid(value):
    try:
        return isinstance(value,str) and str(uuid.UUID(value))==value
    except (TypeError,ValueError):
        return False


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_readonly_web_ceremonies(
        challenge_id TEXT PRIMARY KEY,
        plan_id TEXT NOT NULL UNIQUE,
        session_hash TEXT NOT NULL,
        expires INTEGER NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0,
        completed_at INTEGER,
        output TEXT,
        pending_job_id TEXT
    )""")
    columns={row[1] for row in db.execute(
        "PRAGMA table_info(nexo_readonly_web_ceremonies)")}
    if "pending_job_id" not in columns:
        db.execute("ALTER TABLE nexo_readonly_web_ceremonies "
                   "ADD COLUMN pending_job_id TEXT")


def completed(db):
    if not ENABLED:
        return {}
    init(db)
    return {row[0]:{"completed_at":row[1],"output":row[2]}
            for row in db.execute("""SELECT plan_id,completed_at,output
                FROM nexo_readonly_web_ceremonies
                WHERE completed_at IS NOT NULL""")}


def status(session_hash,challenge_id):
    """Read an existing queue receipt; never enqueue or execute anything.

    Every lookup is session-bound and scoped to its own readonly_complete job.
    Expired/absent receipts remain unknown rather than claiming a failed run.
    """
    if not ENABLED:
        return {"error":"Read-only status is disabled"}
    if (not isinstance(session_hash,str) or len(session_hash)!=64
            or not _uuid(challenge_id)):
        return {"error":"Invalid confirmation lookup"}
    with closing(connection()) as db:
        init(db)
        entry=db.execute("""SELECT pending_job_id,completed_at,output,consumed
            FROM nexo_readonly_web_ceremonies
            WHERE challenge_id=? AND session_hash=?""",
            (challenge_id,session_hash)).fetchone()
        if not entry:
            return {"error":"Confirmation not found in owner session"}
        job_id,completed_at,output,consumed=entry
        if completed_at is not None:
            return {"state":"succeeded","executed":True,"modified":False,
                    "operation":"git.status","target":"nexo-commander",
                    "output":output or ""}
        if consumed!=1 or not _uuid(job_id):
            return {"state":"confirmation_unavailable","executed":None}
        available=db.execute("""SELECT 1 FROM sqlite_master
            WHERE type='table' AND name='nexo_file_jobs'""").fetchone()
        if not available:
            return {"state":"confirmation_unavailable","executed":None}
        row=db.execute("""SELECT state,result,task,device_id
            FROM nexo_file_jobs WHERE job_id=?""",(job_id,)).fetchone()
        if row is None:
            return {"state":"confirmation_unavailable","executed":None}
        queue_state,raw_result,raw_task,device_id=row
        try:
            task=json.loads(raw_task)
            if (device_id!=OWNER_VPS_ID
                    or task.get("operation")!="readonly_complete"
                    or task.get("challenge_id")!=challenge_id
                    or task.get("path")!=""):
                return {"state":"confirmation_unavailable","executed":None}
        except (ValueError,TypeError,AttributeError):
            return {"state":"confirmation_unavailable","executed":None}
        if queue_state in ("queued","claimed"):
            return {"state":"pending_confirmation","executed":None}
        if queue_state!="done":
            return {"state":"confirmation_unavailable","executed":None}
        try:
            answer=json.loads(raw_result)
            if not isinstance(answer,dict):
                raise ValueError("Invalid broker result")
        except (ValueError,TypeError):
            return {"state":"confirmation_unavailable","executed":None}
        if answer.get("executed") is False:
            return {"state":"refused","executed":False}
        text=answer.get("output")
        if (answer.get("state")!="succeeded"
                or answer.get("executed") is not True
                or answer.get("modified") is not False
                or (answer.get("operation"),answer.get("target"))!=SCOPE
                or not isinstance(text,str) or len(text.encode("utf-8"))>4096):
            return {"state":"confirmation_unavailable","executed":None}
        db.execute("""UPDATE nexo_readonly_web_ceremonies SET
            completed_at=?,output=? WHERE challenge_id=? AND session_hash=?
            AND consumed=1 AND pending_job_id=? AND completed_at IS NULL""",
            (int(time.time()),text,challenge_id,session_hash,job_id))
        return {"state":"succeeded","executed":True,"modified":False,
                "operation":"git.status","target":"nexo-commander",
                "output":text}


async def begin(session_hash,plan_id):
    if not ENABLED or not plan_signer.os.environ.get(
            plan_signer.ENABLE_FLAG)=="yes":
        return {"error":"Read-only owner confirmation not enabled"}
    if not isinstance(session_hash,str) or len(session_hash)!=64:
        return {"error":"Invalid owner session"}
    now=int(time.time())
    with closing(connection()) as db:
        init(db)
        plan=_exact_plan(db,plan_id,now)
        if (not plan or plan["device_id"]!=OWNER_VPS_ID
                or (plan["operation"],plan["target"])!=SCOPE):
            return {"error":"Read-only plan missing, expired, or modified"}
        if db.execute("""SELECT 1 FROM nexo_readonly_web_ceremonies
                WHERE plan_id=?""",(plan_id,)).fetchone():
            return {"error":"Plan already challenged"}
        active=db.execute("""SELECT count(*) FROM nexo_readonly_web_ceremonies
            WHERE session_hash=? AND expires>? AND consumed=0""",
            (session_hash,now)).fetchone()[0]
        if active>=MAX_ACTIVE:
            return {"error":"Too many active read-only challenges"}
        ids=[row[0] for row in db.execute("""SELECT credential_id
            FROM nexo_passkey_credentials WHERE revoked=0""")]
        if len(ids)!=1:
            return {"error":"Exactly one enrolled owner passkey is required"}
        attestation=plan_signer.sign_existing_plan(db,plan_id,now=now)
        if not isinstance(attestation,dict) or "error" in attestation:
            return {"error":"Gateway plan signing not configured"}
    reply=await asyncio.to_thread(
        queue_and_wait,"readonly_prepare","",OWNER_VPS_ID,
        envelope=attestation)
    if not isinstance(reply,dict) or "error" in reply:
        return {"error":reply.get("error","Broker unavailable")
                if isinstance(reply,dict) else "Broker unavailable"}
    try:
        cid=reply["challenge_id"]
        raw=_decode(reply["webauthn_challenge"])
        expiry=reply["expires"]
        returned_at=int(time.time())
        if (not _uuid(cid) or len(raw)!=32 or type(expiry)!=int
                or not returned_at<expiry<=returned_at+95
                or reply["intent"]!="read_only_execution"
                or reply["executable"] is not False
                or reply["plan_id"]!=plan_id
                or (reply["operation"],reply["target"])!=SCOPE):
            raise ValueError("Unexpected broker proof")
    except (KeyError,TypeError,ValueError):
        return {"error":"Broker challenge did not match plan"}
    with closing(connection()) as db:
        init(db)
        if _exact_plan(db,plan_id,int(time.time()))!=plan:
            return {"error":"Plan changed before biometric challenge"}
        try:
            db.execute("""INSERT INTO nexo_readonly_web_ceremonies
                (challenge_id,plan_id,session_hash,expires)
                VALUES (?,?,?,?)""",(cid,plan_id,session_hash,expiry))
        except sqlite3.IntegrityError:
            return {"error":"Plan already challenged"}
    return {"challenge_id":cid,
            "options":_authentication_options(challenge=raw,rp_id=RP_ID,ids=ids),
            "plan":plan,"expires":expiry,"executable":False}


async def finish(session_hash,challenge_id,response):
    if not ENABLED or not plan_signer.os.environ.get(
            plan_signer.ENABLE_FLAG)=="yes":
        return {"error":"Read-only owner confirmation not enabled"}
    if not isinstance(session_hash,str) or len(session_hash)!=64:
        return {"error":"Invalid owner session"}
    if not _uuid(challenge_id) or not isinstance(response,dict):
        return {"error":"Invalid owner assertion"}
    now=int(time.time())
    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        record=db.execute("""SELECT plan_id FROM nexo_readonly_web_ceremonies
            WHERE challenge_id=? AND session_hash=? AND consumed=0
            AND expires>?""",(challenge_id,session_hash,now)).fetchone()
        if not record:
            db.execute("ROLLBACK")
            return {"error":"Read-only challenge expired or used"}
        plan=_exact_plan(db,record[0],now)
        if (not plan or plan["device_id"]!=OWNER_VPS_ID
                or (plan["operation"],plan["target"])!=SCOPE):
            db.execute("ROLLBACK")
            return {"error":"Read-only plan revoked or expired"}
        fresh=plan_signer.sign_existing_plan(db,record[0],now=now)
        if not isinstance(fresh,dict) or "error" in fresh:
            db.execute("ROLLBACK")
            return {"error":"Gateway did not attest active plan"}
        db.execute("""UPDATE nexo_readonly_web_ceremonies SET consumed=1
            WHERE challenge_id=? AND session_hash=?""",(challenge_id,session_hash))
        db.execute("COMMIT")
    reply=await asyncio.to_thread(queue_and_wait,"readonly_complete","",
        OWNER_VPS_ID,challenge_id=challenge_id,response=response,envelope=fresh)
    if isinstance(reply,dict) and reply.get("state")=="pending_confirmation":
        # Bind the queue receipt to the original owner session and ceremony.
        job_id=reply.get("job_id")
        if not _uuid(job_id):
            return {"state":"confirmation_unavailable","executed":None}
        with closing(connection()) as db:
            init(db)
            saved=db.execute("""UPDATE nexo_readonly_web_ceremonies
                SET pending_job_id=? WHERE challenge_id=? AND session_hash=?
                AND consumed=1 AND pending_job_id IS NULL""",
                (job_id,challenge_id,session_hash)).rowcount
        if saved!=1:
            return {"state":"confirmation_unavailable","executed":None}
        return {"state":"pending_confirmation","executed":None,
                "note":"Waiting for independently verified broker result"}
    if not isinstance(reply,dict) or "error" in reply:
        return {"error":reply.get("error","Broker unavailable")
                if isinstance(reply,dict) else "Broker unavailable"}
    output=reply.get("output")
    if (reply.get("executed") is not True or reply.get("modified") is not False
            or reply.get("state")!="succeeded"
            or (reply.get("operation"),reply.get("target"))!=SCOPE
            or not isinstance(output,str) or len(output.encode())>4096):
        return {"error":"Broker did not confirm read-only operation"}
    with closing(connection()) as db:
        init(db)
        db.execute("""UPDATE nexo_readonly_web_ceremonies SET
            completed_at=?,output=? WHERE challenge_id=? AND session_hash=?
            AND consumed=1 AND completed_at IS NULL""",
            (int(time.time()),output,challenge_id,session_hash))
    return {"state":"succeeded","executed":True,"modified":False,
            "operation":"git.status","target":"nexo-commander","output":output}
