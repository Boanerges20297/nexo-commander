"""Hash-linked audit trail for NEXO Remote terminal inputs.

Unlike the legacy command audit, this ledger intentionally stores a bounded,
redacted command preview so the owner can answer "what was typed?".  The exact
input is represented by SHA-256; obvious credentials are masked before storage.
"""
import hashlib
import json
import re
import time

EVENTS=frozenset({"queued","approval_requested","approval_consumed","blocked",
                  "input_delivered","input_rejected"})
RISKS=frozenset({"normal","critical","destructive"})
ZERO="0"*64
HEX=re.compile(r"^[0-9a-f]{64}$")


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),
                      ensure_ascii=True,allow_nan=False).encode("ascii")


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_terminal_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        occurred_at INTEGER NOT NULL,
        event TEXT NOT NULL,
        device_id TEXT NOT NULL,
        instance_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        risk TEXT NOT NULL,
        command_sha256 TEXT NOT NULL,
        command_redacted TEXT NOT NULL,
        previous_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL
    )""")


def _row_data(row):
    return {"occurred_at":row[0],"event":row[1],"device_id":row[2],
            "instance_id":row[3],"session_id":row[4],"risk":row[5],
            "command_sha256":row[6],"command_redacted":row[7],
            "previous_hash":row[8]}


def append(db,*,event,device_id,instance_id,session_id,risk,
           command_sha256,command_redacted):
    if not db.in_transaction:
        raise RuntimeError("Terminal audit requires a write transaction")
    if event not in EVENTS or risk not in RISKS or not HEX.fullmatch(command_sha256):
        raise ValueError("Invalid terminal audit event")
    for value in (device_id,instance_id,session_id):
        if not isinstance(value,str) or not 1<=len(value)<=128:
            raise ValueError("Invalid terminal audit identity")
    if not isinstance(command_redacted,str) or len(command_redacted)>2000:
        raise ValueError("Invalid redacted command")
    init(db)
    last=db.execute("""SELECT occurred_at,event,device_id,instance_id,session_id,
        risk,command_sha256,command_redacted,previous_hash,event_hash
        FROM nexo_terminal_audit ORDER BY id DESC LIMIT 1""").fetchone()
    previous=last[-1] if last else ZERO
    if last and hashlib.sha256(canonical(_row_data(last))).hexdigest()!=previous:
        raise RuntimeError("Terminal audit integrity check failed")
    data={"occurred_at":int(time.time()),"event":event,
          "device_id":device_id,"instance_id":instance_id,
          "session_id":session_id,"risk":risk,
          "command_sha256":command_sha256,
          "command_redacted":command_redacted,
          "previous_hash":previous}
    event_hash=hashlib.sha256(canonical(data)).hexdigest()
    db.execute("""INSERT INTO nexo_terminal_audit
        (occurred_at,event,device_id,instance_id,session_id,risk,
         command_sha256,command_redacted,previous_hash,event_hash)
        VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (data["occurred_at"],event,device_id,instance_id,session_id,risk,
         command_sha256,command_redacted,previous,event_hash))
    return event_hash


def verify(db):
    init(db)
    rows=db.execute("""SELECT id,occurred_at,event,device_id,instance_id,
        session_id,risk,command_sha256,command_redacted,previous_hash,event_hash
        FROM nexo_terminal_audit ORDER BY id""").fetchall()
    previous=ZERO
    for row in rows:
        id_,*fields=row
        data=_row_data(fields)
        actual=hashlib.sha256(canonical(data)).hexdigest()
        if data["previous_hash"]!=previous or actual!=fields[-1]:
            return {"ok":False,"events":len(rows),"bad_event_id":id_}
        previous=fields[-1]
    return {"ok":True,"events":len(rows),"last_hash":previous}


def recent(db,limit=30):
    if type(limit) is not int or not 1<=limit<=100:
        raise ValueError("Invalid audit limit")
    init(db)
    rows=db.execute("""SELECT occurred_at,event,device_id,instance_id,
        session_id,risk,command_sha256,command_redacted,event_hash
        FROM nexo_terminal_audit ORDER BY id DESC LIMIT ?""",(limit,)).fetchall()
    names=("occurred_at","event","device_id","instance_id","session_id","risk",
           "command_sha256","command","event_hash")
    return [dict(zip(names,row)) for row in rows]


def recent_for_device(db,device_id,limit=30):
    if type(limit) is not int or not 1<=limit<=100:
        raise ValueError("Invalid audit limit")
    if not isinstance(device_id,str) or not device_id:
        raise ValueError("Invalid audit device")
    init(db)
    rows=db.execute("""SELECT occurred_at,event,device_id,instance_id,
        session_id,risk,command_sha256,command_redacted,event_hash
        FROM nexo_terminal_audit WHERE device_id=?
        ORDER BY id DESC LIMIT ?""",(device_id,limit)).fetchall()
    names=("occurred_at","event","device_id","instance_id","session_id","risk",
           "command_sha256","command","event_hash")
    return [dict(zip(names,row)) for row in rows]
