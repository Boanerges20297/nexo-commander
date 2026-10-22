"""Owner-WebAuthn-authorized use of an already root-launched NEXO Remote agent.

This module never escalates privileges or launches privileged processes.
Only the specifically enrolled root device may receive a temporary lease,
bound to its current authenticated agent instance. Leases are revoked on
instance replacement and expire after 15 minutes.
"""
from contextlib import closing
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid

from device_registry import connection
from passkey_stepup import (
    _authentication_options, _b64, _bounded_response,
    _verify_authentication, rp_config, init as passkey_init,
)

LEASE_SECONDS=900
REQUEST_SECONDS=300
AUTH_SECONDS=90
ROOT_DEVICE=os.environ.get("NEXO_ROOT_REMOTE_DEVICE_ID", "")


def _extra_root_devices():
    """Additional, separately enrolled root identities; reject malformed IDs."""
    devices=set()
    for raw in os.environ.get("NEXO_ROOT_REMOTE_EXTRA_DEVICE_IDS", "").split(","):
        value=raw.strip().lower()
        try:
            if value and str(uuid.UUID(value)) == value:
                devices.add(value)
        except ValueError:
            continue
    return frozenset(devices)


EXTRA_ROOT_DEVICES=_extra_root_devices()


def configured_devices():
    """Explicit allowlist, preserving the canonical BTA root device."""
    return tuple(dict.fromkeys(
        ([ROOT_DEVICE] if ROOT_DEVICE else []) + sorted(EXTRA_ROOT_DEVICES)))



def enabled_device(device_id):
    return bool(device_id and device_id in configured_devices())


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_root_requests (
        request_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL, instance_id TEXT NOT NULL,
        created INTEGER NOT NULL, expires INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending'
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_root_challenges (
        challenge_id TEXT PRIMARY KEY, request_id TEXT NOT NULL,
        session_hash TEXT NOT NULL, challenge BLOB NOT NULL,
        expires INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_root_leases (
        device_id TEXT NOT NULL, instance_id TEXT NOT NULL,
        expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
        request_id TEXT NOT NULL,
        PRIMARY KEY(device_id,instance_id)
    )""")


def _resident_instance(db, device_id):
    from terminal_jobs import AGENT_STALE_SECONDS, init as terminal_init
    terminal_init(db)
    row=db.execute("""SELECT instance_id,launcher_user,platform,last_seen
        FROM nexo_remote_agents WHERE device_id=?""",(device_id,)).fetchone()
    if (not row or row[1]!="root" or row[2].lower()!="linux"
            or row[3] < int(time.time())-AGENT_STALE_SECONDS):
        return None
    return row[0]


def valid(db,device_id,instance_id):
    if not enabled_device(device_id): return True
    init(db)
    row=db.execute("""SELECT expires FROM nexo_root_leases
        WHERE device_id=? AND instance_id=? AND revoked=0
          AND expires>?""",(device_id,instance_id,int(time.time()))).fetchone()
    return bool(row)


def lease_expiry(device_id,instance_id):
    if not enabled_device(device_id):return None
    with closing(connection()) as db:
        init(db)
        row=db.execute("""SELECT expires FROM nexo_root_leases
            WHERE device_id=? AND instance_id=? AND revoked=0 AND expires>?""",
            (device_id,instance_id,int(time.time()))).fetchone()
        return row[0] if row else None


def require(device_id,instance_id):
    if not enabled_device(device_id):return None
    with closing(connection()) as db:
        init(db)
        if valid(db,device_id,instance_id):return None
        if _resident_instance(db,device_id)!=instance_id:
            return {"error":"Sessao root nao corresponde ao agente registrado"}
        now=int(time.time())
        db.execute("BEGIN IMMEDIATE")
        request=db.execute("""SELECT request_id FROM nexo_root_requests
           WHERE device_id=? AND instance_id=? AND state='pending'
             AND expires>? ORDER BY created DESC LIMIT 1""",
             (device_id,instance_id,now)).fetchone()
        ident=request[0] if request else str(uuid.uuid4())
        if not request:
            db.execute("""INSERT INTO nexo_root_requests
                (request_id,device_id,instance_id,created,expires)
                VALUES(?,?,?,?,?)""",
                (ident,device_id,instance_id,now,now+REQUEST_SECONDS))
        db.execute("COMMIT")
        return {"status":"owner_passkey_required","request_id":ident,
                "owner_url":"https://nexo.neuro-diagnosis.tech/approve/passkeys",
                "note":"Root remoto bloqueado. Confirme pessoalmente via passkey."}


def pending(db):
    init(db)
    if not configured_devices():return []
    now=int(time.time())
    rows=db.execute("""SELECT request_id,device_id,instance_id,expires
        FROM nexo_root_requests WHERE state='pending' AND expires>?
        ORDER BY created DESC LIMIT 50""",(now,)).fetchall()
    return [{"request_id":r[0],"device_id":r[1],
             "instance_id":r[2],"expires":r[3]} for r in rows
             if enabled_device(r[1]) and _resident_instance(db,r[1])==r[2]]


def begin(db,session_hash,request_id):
    rp_config()
    try:request_id=str(uuid.UUID(str(request_id)))
    except (ValueError,TypeError):return {"error":"Pedido invalido"}
    passkey_init(db)
    init(db)
    now=int(time.time())
    request=db.execute("""SELECT device_id,instance_id FROM nexo_root_requests
        WHERE request_id=? AND state='pending' AND expires>?""",
        (request_id,now)).fetchone()
    if (not request or not enabled_device(request[0])
            or _resident_instance(db,request[0])!=request[1]):
        return {"error":"Sessao root indisponivel ou expirada"}
    keys=db.execute("""SELECT credential_id FROM nexo_passkey_credentials
        WHERE revoked=0""").fetchall()
    if len(keys)!=1:return {"error":"Passkey do proprietario nao cadastrada"}
    challenge=hashlib.sha256(json.dumps({
        "purpose":"NEXO root remote session authorization v1",
        "request_id":request_id,"device":request[0],"instance":request[1],
        "nonce":secrets.token_hex(32)},sort_keys=True).encode()).digest()
    cid=str(uuid.uuid4())
    db.execute("BEGIN IMMEDIATE")
    db.execute("""INSERT INTO nexo_root_challenges VALUES(?,?,?,?,?,0)""",
               (cid,request_id,session_hash,challenge,now+AUTH_SECONDS))
    db.execute("COMMIT")
    return {"challenge_id":cid,"options":_authentication_options(
        challenge=challenge,rp_id=rp_config()[1],ids=[keys[0][0]]),
        "expires_in":AUTH_SECONDS}


def complete(db,session_hash,challenge_id,response):
    try:challenge_id=str(uuid.UUID(str(challenge_id)))
    except (ValueError,TypeError):return {"error":"Desafio invalido"}
    if not _bounded_response(response):return {"error":"Assinatura invalida"}
    origin,rp_id=rp_config()
    init(db);passkey_init(db)
    now=int(time.time())
    db.execute("BEGIN IMMEDIATE")
    row=db.execute("""SELECT request_id,challenge FROM nexo_root_challenges
        WHERE challenge_id=? AND session_hash=? AND consumed=0
        AND expires>?""",(challenge_id,session_hash,now)).fetchone()
    if not row:
        db.execute("ROLLBACK")
        return {"error":"Desafio expirado ou ja usado"}
    db.execute("""UPDATE nexo_root_challenges SET consumed=1
        WHERE challenge_id=?""",(challenge_id,))
    db.execute("COMMIT")
    request_id,challenge=row
    request=db.execute("""SELECT device_id,instance_id FROM nexo_root_requests
        WHERE request_id=? AND state='pending' AND expires>?""",
        (request_id,now)).fetchone()
    if (not request or not enabled_device(request[0])
            or _resident_instance(db,request[0])!=request[1]):
        return {"error":"Sessao root alterada ou expirada"}
    cid=response.get("id") if isinstance(response,dict) else None
    key=db.execute("""SELECT public_key,sign_count FROM nexo_passkey_credentials
        WHERE credential_id=? AND revoked=0""",(cid,)).fetchone()
    if not key:return {"error":"Passkey desconhecida"}
    try:
        result=_verify_authentication(response,challenge=challenge,
            origin=origin,rp_id=rp_id,public_key=key[0],counter=key[1])
        if not result.user_verified or _b64(result.credential_id)!=cid:
            return {"error":"Prova biometrica nao confirmada"}
        count=result.new_sign_count
        if type(count) is not int or count<0:raise ValueError("Counter")
    except Exception:
        return {"error":"Assinatura WebAuthn recusada"}
    db.execute("BEGIN IMMEDIATE")
    latest=db.execute("""SELECT sign_count FROM nexo_passkey_credentials
        WHERE credential_id=? AND revoked=0""",(cid,)).fetchone()
    current=db.execute("""SELECT state,expires FROM nexo_root_requests
        WHERE request_id=? AND device_id=? AND instance_id=?""",
        (request_id,*request)).fetchone()
    if (not latest or latest[0]!=key[1] or (key[1]>0 and count<=key[1])
            or not current or current[0]!="pending" or current[1]<=int(time.time())
            or _resident_instance(db,request[0])!=request[1]):
        db.execute("ROLLBACK")
        return {"error":"Pedido mudou ou assinatura repetida"}
    db.execute("UPDATE nexo_passkey_credentials SET sign_count=? WHERE credential_id=?",
               (count,cid))
    db.execute("UPDATE nexo_root_requests SET state='approved' WHERE request_id=?",
               (request_id,))
    until=int(time.time())+LEASE_SECONDS
    db.execute("""INSERT INTO nexo_root_leases
         (device_id,instance_id,expires,revoked,request_id)
         VALUES(?,?,?,0,?)
         ON CONFLICT(device_id,instance_id) DO UPDATE SET
           expires=excluded.expires,revoked=0,request_id=excluded.request_id""",
           (request[0],request[1],until,request_id))
    db.execute("COMMIT")
    return {"authorized":True,"device_id":request[0],
            "expires":until,"seconds":LEASE_SECONDS}


def revoke(db,device_id):
    init(db)
    if not enabled_device(device_id):return {"error":"Device not authorized"}
    db.execute("""UPDATE nexo_root_leases SET revoked=1
                  WHERE device_id=? AND revoked=0""",(device_id,))
    return {"revoked":True}
