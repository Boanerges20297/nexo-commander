"""Owner-scoped short-lived requests for read-only actions by notebook agents.

The MCP gateway queues typed requests. An authenticated agent retrieves only its
own requests through the WireGuard-only agent hub. No shell or write operations.
"""
import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager, closing

from device_registry import connection, list_devices, token_hash
import hmac

LIMIT=24000
DEADLINE=25
ALLOWED=frozenset(("list_dir","read_text"))

@contextmanager
def _db():
    # sqlite3.Connection.__exit__ commits/rolls back but DOES NOT close it.
    # The leaked handle prevents Windows from deleting the temporary test DB.
    # Close explicitly on every path, including early returns and exceptions.
    with closing(connection()) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS readonly_jobs (
            job_id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            operation TEXT NOT NULL,
            path TEXT NOT NULL,
            state TEXT NOT NULL,
            created INTEGER NOT NULL,
            payload TEXT,
            completed INTEGER
        )""")
        yield db

def authenticated(db, device_id, secret):
    record=db.execute(
        "SELECT secret_hash,revoked FROM devices WHERE device_id=?",
        (device_id,)
    ).fetchone()
    return bool(record and not record[1] and
                hmac.compare_digest(record[0],token_hash(secret)))

def pick_device(wanted):
    devices=[x for x in list_devices() if x["status"]=="online"]
    if wanted:
        if not any(x["id"]==wanted for x in devices):
            raise ValueError("Dispositivo nao encontrado ou offline")
        return wanted
    if len(devices)!=1:
        raise ValueError("Selecione o ID de um dispositivo online em list_devices")
    return devices[0]["id"]

def queue_and_wait(op, path, device_id=""):
    if op not in ALLOWED:
        return {"error":"Operacao nao permitida"}
    if not isinstance(path,str) or len(path)>240:
        return {"error":"Caminho invalido"}
    try:
        chosen=pick_device(device_id)
    except ValueError as exc:
        return {"error":str(exc)}
    job=str(uuid.uuid4())
    with _db() as db:
        db.execute("DELETE FROM readonly_jobs WHERE created<?", (int(time.time())-3600,))
        existing=db.execute(
            "SELECT COUNT(*) FROM readonly_jobs WHERE device_id=? AND state IN ('queued','claimed')",
            (chosen,)
        ).fetchone()[0]
        if existing>=4:
            return {"error":"Ha solicitacoes pendentes demais"}
        db.execute(
            "INSERT INTO readonly_jobs(job_id,device_id,operation,path,state,created) VALUES(?,?,?,?,?,?)",
            (job,chosen,op,path,"queued",int(time.time()))
        )
    end=time.monotonic()+DEADLINE
    while time.monotonic()<end:
        with _db() as db:
            row=db.execute(
                "SELECT state,payload FROM readonly_jobs WHERE job_id=?",
                (job,)
            ).fetchone()
            if row and row[0]=="done":
                try:
                    output=json.loads(row[1] or "{}")
                except json.JSONDecodeError:
                    output={"error":"Resposta invalida do agente"}
                db.execute("DELETE FROM readonly_jobs WHERE job_id=?",(job,))
                return output
        time.sleep(0.4)
    with _db() as db:
        db.execute(
            "UPDATE readonly_jobs SET state='expired' WHERE job_id=? AND state!='done'",
            (job,)
        )
        row=db.execute("SELECT state,payload FROM readonly_jobs WHERE job_id=?",(job,)).fetchone()
        if row and row[0]=="done":
            result=json.loads(row[1] or "{}")
            db.execute("DELETE FROM readonly_jobs WHERE job_id=?",(job,))
            return result
    return {"error":"Tempo limite: agente nao respondeu (25 segundos)"}

def claim(device_id,secret):
    with _db() as db:
        db.execute("BEGIN IMMEDIATE")
        if not authenticated(db,device_id,secret):
            db.execute("ROLLBACK")
            return None
        now=int(time.time())
        db.execute(
            "UPDATE readonly_jobs SET state='expired' WHERE device_id=? AND state='queued' AND created<?",
            (device_id,now-40)
        )
        row=db.execute(
            "SELECT job_id,operation,path FROM readonly_jobs WHERE device_id=? AND state='queued' ORDER BY created,job_id LIMIT 1",
            (device_id,)
        ).fetchone()
        if not row:
            db.execute("COMMIT")
            return {}
        db.execute(
            "UPDATE readonly_jobs SET state='claimed' WHERE job_id=?",
            (row[0],)
        )
        db.execute("COMMIT")
        return {"job_id":row[0],"operation":row[1],"path":row[2]}

def complete(device_id,secret,job_id,result):
    if not isinstance(result,dict):
        return False
    raw=json.dumps(result,ensure_ascii=False)
    if len(raw.encode("utf-8"))>LIMIT:
        return False
    with _db() as db:
        if not authenticated(db,device_id,secret):
            return False
        cur=db.execute(
            "UPDATE readonly_jobs SET state='done',payload=?,completed=? WHERE job_id=? AND device_id=? AND state='claimed'",
            (raw,int(time.time()),job_id,device_id)
        )
        return cur.rowcount==1
