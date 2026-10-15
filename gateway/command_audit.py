"""NEXO owner command audit trail — hash-linked, not tamper-proof.

Every event is inserted in the SAME SQLite write transaction as its command
state transition, under BEGIN IMMEDIATE. Only metadata and SHA-256 digests are
stored: never credentials, stdout/stderr, argv or approval cookies.

A DB administrator can rewrite this ledger and recalculate the chain. Export
to independent storage is required before claiming tamper resistance.
"""
import hashlib
import json
import re
import time

EVENTS = frozenset({
    "requested", "approved", "rejected", "cancelled",
    "agent_claimed", "agent_completed", "admin_plan_prepared",
})
ZERO = "0" * 64
HEXDIGEST = re.compile(r"^[a-f0-9]{64}$")


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_command_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        occurred_at INTEGER NOT NULL,
        event TEXT NOT NULL,
        device_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        result_sha256 TEXT NOT NULL,
        previous_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL
    )""")


def _data(row):
    return {
        "occurred_at": row[0], "event": row[1],
        "device_id": row[2], "request_id": row[3],
        "task_id": row[4], "job_id": row[5],
        "payload_sha256": row[6], "result_sha256": row[7],
        "previous_hash": row[8],
    }


def append(db, *, event, device_id, request_id, task_id,
           job_id="", payload_sha256="", result_sha256=""):
    """Caller must hold BEGIN IMMEDIATE to serialize audit and business state."""
    if not db.in_transaction:
        raise RuntimeError("Audit requires a surrounding write transaction")
    if event not in EVENTS:
        raise ValueError("Unknown audit event")
    for name, value in (("device", device_id), ("request", request_id),
                        ("task", task_id), ("job", job_id)):
        if (not isinstance(value, str) or len(value) > 128
                or (name in ("device", "request", "task") and not value)):
            raise ValueError("Invalid audit field: " + name)
    for value in (payload_sha256, result_sha256):
        if value and (not isinstance(value, str) or not HEXDIGEST.fullmatch(value)):
            raise ValueError("Invalid audit digest")
    init(db)
    last = db.execute("""SELECT occurred_at,event,device_id,request_id,task_id,
            job_id,payload_sha256,result_sha256,previous_hash,event_hash
            FROM nexo_command_audit ORDER BY id DESC LIMIT 1""").fetchone()
    previous = last[-1] if last else ZERO
    if last and hashlib.sha256(canonical(_data(last))).hexdigest() != previous:
        raise RuntimeError("Audit ledger integrity check failed")
    row = {
        "occurred_at": int(time.time()),
        "event": event, "device_id": device_id,
        "request_id": request_id, "task_id": task_id,
        "job_id": job_id, "payload_sha256": payload_sha256,
        "result_sha256": result_sha256,
        "previous_hash": previous,
    }
    hash_value = digest(row)
    db.execute("""INSERT INTO nexo_command_audit
        (occurred_at,event,device_id,request_id,task_id,job_id,
         payload_sha256,result_sha256,previous_hash,event_hash)
        VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (row["occurred_at"], event, device_id, request_id, task_id, job_id,
         payload_sha256, result_sha256, previous, hash_value))
    return hash_value


def verify(db):
    init(db)
    rows = db.execute("""SELECT id,occurred_at,event,device_id,request_id,
        task_id,job_id,payload_sha256,result_sha256,previous_hash,event_hash
        FROM nexo_command_audit ORDER BY id""").fetchall()
    previous = ZERO
    for row in rows:
        id_, *fields = row
        data = _data(fields)
        actual = hashlib.sha256(canonical(data)).hexdigest()
        if data["previous_hash"] != previous or actual != fields[-1]:
            return {"ok": False, "events": len(rows),
                    "bad_event_id": id_}
        previous = fields[-1]
    return {"ok": True, "events": len(rows), "last_hash": previous}


def recent(db, limit=30):
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Invalid audit limit")
    init(db)
    rows = db.execute("""SELECT occurred_at,event,device_id,request_id,
        task_id,job_id,payload_sha256,result_sha256,event_hash
        FROM nexo_command_audit ORDER BY id DESC LIMIT ?""",
        (limit,)).fetchall()
    return [dict(zip(("occurred_at", "event", "device_id", "request_id",
                      "task_id", "job_id", "payload_sha256",
                      "result_sha256", "event_hash"), row)) for row in rows]


def record_job_event(db, job_id, event, result=None):
    """Only command jobs are audited; unrelated file-job protocol unchanged."""
    exists = db.execute("""SELECT 1 FROM sqlite_master
        WHERE type='table' AND name='nexo_command_requests'""").fetchone()
    if not exists:
        return
    row = db.execute("""SELECT device_id,request_id,task_id,argv_json,
                               workdir,timeout_seconds
        FROM nexo_command_requests WHERE job_id=?""", (job_id,)).fetchone()
    if not row:
        return
    device_id, request_id, task_id, argv_json, workdir, timeout_seconds = row
    payload_sha256 = digest({"argv": json.loads(argv_json),
                             "workdir": workdir,
                             "timeout_seconds": timeout_seconds})
    result_sha256 = digest(result) if result is not None else ""
    append(db, event=event, device_id=device_id, request_id=request_id,
           task_id=task_id, job_id=job_id,
           payload_sha256=payload_sha256, result_sha256=result_sha256)
