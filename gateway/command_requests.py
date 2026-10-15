"""One-command, one-use owner approvals for the existing VPN process queue.

This does not enable general shell access. A request is checked against the
Gateway's explicit diagnostic command allowlist. The authenticated owner
authorizes the exact argv/workdir/timeout shown on the portal; approval
enqueues one job, never a reusable run_process privilege or bearer token.
"""
from contextlib import closing
import json
import time
import uuid

from device_registry import connection, list_devices
from process_policy import approved as process_allowed
from command_audit import append as audit_append, digest as audit_digest

PENDING_SECONDS = 20 * 60
MAX_PENDING_PER_DEVICE = 6
MAX_RESULT = 24000


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_command_requests (
        request_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        description TEXT NOT NULL,
        argv_json TEXT NOT NULL,
        workdir TEXT NOT NULL,
        timeout_seconds INTEGER NOT NULL,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        job_id TEXT
    )""")


def _validate(*, device_id, task_id, description, argv, workdir, timeout_seconds):
    from approval_portal import VALID_TASK  # import late to avoid circular route imports
    if (not isinstance(task_id, str) or not VALID_TASK.fullmatch(task_id)
            or not isinstance(description, str)
            or not 1 <= len(description.strip()) <= 300):
        return "Invalid task ID or description"
    try:
        device_id = str(uuid.UUID(device_id))
    except (TypeError, ValueError):
        return "Invalid device"
    if (not isinstance(argv, list) or not 1 <= len(argv) <= 32
            or not all(isinstance(a, str) and 0 < len(a) <= 2000 and "\x00" not in a for a in argv)
            or len(json.dumps(argv, ensure_ascii=False).encode("utf-8")) > 4096
            or not process_allowed(argv)):
        return "Command is not in the diagnostic allowlist"
    if (not isinstance(workdir, str) or len(workdir) > 240
            or "\x00" in workdir or workdir.startswith(("/", "\\"))
            or any(p in ("..", ".") or p.startswith(".") for p in workdir.replace("\\", "/").split("/") if p)
            or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 12):
        return "Invalid workdir or timeout"
    if argv[0] in ("docker", "systemctl", "journalctl") and workdir:
        return "Host diagnostics must use the default workdir"
    return None


def request_command(*, device_id, task_id, description, argv, workdir="", timeout_seconds=10):
    problem = _validate(device_id=device_id, task_id=task_id,
                        description=description, argv=argv,
                        workdir=workdir, timeout_seconds=timeout_seconds)
    if problem:
        return {"error": problem}
    device_id = str(uuid.UUID(device_id))
    inventory = list_devices()
    matching = [d for d in inventory if d["id"] == device_id]
    if (len(matching) != 1 or matching[0]["status"] != "online"
            or not str(matching[0].get("agent_version", "")).startswith(("0.4.", "linux-0.4."))):
        return {"error": "Device offline or process agent unsupported"}
    if not process_allowed(argv, platform=matching[0]["platform"]):
        return {"error": "Command unavailable on this platform"}
    from approval_portal import BASE
    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        now = int(time.time())
        count = db.execute("""SELECT COUNT(*) FROM nexo_command_requests
            WHERE device_id=? AND status='pending' AND expires>?""",
            (device_id, now)).fetchone()[0]
        if count >= MAX_PENDING_PER_DEVICE:
            db.execute("ROLLBACK")
            return {"error": "Too many pending command requests"}
        rid = str(uuid.uuid4())
        db.execute("""INSERT INTO nexo_command_requests
            (request_id, device_id, task_id, description, argv_json, workdir,
             timeout_seconds, created, expires)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (rid, device_id, task_id, description.strip(),
             json.dumps(argv, ensure_ascii=False, separators=(",", ":")),
             workdir, timeout_seconds, now, now + PENDING_SECONDS))
        audit_append(db, event="requested", device_id=device_id,
                     request_id=rid, task_id=task_id,
                     payload_sha256=audit_digest({"argv": argv, "workdir": workdir,
                                                  "timeout_seconds": timeout_seconds}))
        db.execute("COMMIT")
    return {"request_id": rid, "status": "pending", "owner_url": BASE + "/approve",
            "scope": "one exact diagnostic command, one execution"}


def pending_for_owner(db):
    init(db)
    now = int(time.time())
    return db.execute("""SELECT r.request_id,r.task_id,r.description,r.argv_json,
            r.workdir,r.timeout_seconds,d.hostname
        FROM nexo_command_requests r JOIN devices d ON d.device_id=r.device_id
        WHERE r.status='pending' AND r.expires>? ORDER BY r.created DESC LIMIT 20""",
        (now,)).fetchall()


def recent_for_owner(db):
    init(db)
    return db.execute("""SELECT r.request_id,r.task_id,r.argv_json,r.status,
            r.job_id,d.hostname
        FROM nexo_command_requests r JOIN devices d ON d.device_id=r.device_id
        WHERE r.status IN ('queued','revoked')
        ORDER BY r.created DESC LIMIT 12""").fetchall()


def _ensure_job_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_file_jobs (
        job_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        task TEXT NOT NULL,
        state TEXT NOT NULL,
        created INTEGER NOT NULL,
        result TEXT,
        completed INTEGER
    )""")


def owner_action(db, *, action, request_id):
    """Return None if request ID doesn't belong here, else bool.

    One BEGIN IMMEDIATE transaction binds approval to insertion of exactly one
    queued command. A later LLM message cannot change the signed-off payload.
    """
    if action not in ("approve", "reject", "revoke"):
        return False
    try:
        request_id = str(uuid.UUID(request_id))
    except (TypeError, ValueError):
        return None
    init(db)
    _ensure_job_table(db)
    db.execute("BEGIN IMMEDIATE")
    row = db.execute("""SELECT device_id,task_id,argv_json,workdir,
          timeout_seconds,status,expires,job_id
          FROM nexo_command_requests WHERE request_id=?""",
                     (request_id,)).fetchone()
    if not row:
        db.execute("ROLLBACK")
        return None
    device, task_id, argv_json, workdir, timeout, status, expiry, job_id = row
    now = int(time.time())
    if action in ("approve", "reject"):
        if status != "pending" or expiry <= now:
            db.execute("ROLLBACK")
            return False
        if action == "approve":
            argv = json.loads(argv_json)
            # Defend if allowed commands change between request and approval.
            device_platform = db.execute(
                "SELECT platform,revoked FROM devices WHERE device_id=?",
                (device,)).fetchone()
            if (not device_platform or device_platform[1]
                    or not process_allowed(argv, platform=device_platform[0])):
                db.execute("ROLLBACK")
                return False
            payload = json.dumps({
                "operation": "run_process", "path": "", "argv": argv,
                "workdir": workdir, "timeout_seconds": timeout
            }, ensure_ascii=False, separators=(",", ":"))
            if len(payload.encode("utf-8")) > 100000:
                db.execute("ROLLBACK")
                return False
            in_flight = db.execute("""SELECT COUNT(*) FROM nexo_file_jobs
                WHERE device_id=? AND state IN ('queued','claimed')""",
                (device,)).fetchone()[0]
            if in_flight >= 4:
                db.execute("ROLLBACK")
                return False
            job_id = str(uuid.uuid4())
            db.execute("""INSERT INTO nexo_file_jobs
                (job_id,device_id,task,state,created) VALUES (?,?,?,'queued',?)""",
                (job_id,device,payload,now))
        db.execute("""UPDATE nexo_command_requests SET status=?,job_id=?
                      WHERE request_id=?""",
                   ("queued" if action == "approve" else "rejected",
                    job_id if action == "approve" else None,request_id))
        audit_append(db, event="approved" if action == "approve" else "rejected",
                     device_id=device, request_id=request_id, task_id=task_id,
                     job_id=job_id if action == "approve" else "",
                     payload_sha256=audit_digest({
                        "argv": json.loads(argv_json), "workdir": workdir,
                        "timeout_seconds": timeout}))
    else:
        if status != "queued" or not job_id:
            db.execute("ROLLBACK")
            return False
        changed = db.execute("""UPDATE nexo_file_jobs SET state='expired'
            WHERE job_id=? AND device_id=? AND state='queued'""",
            (job_id, device)).rowcount
        if changed != 1:
            # Already claimed/executed: cannot pretend to cancel it.
            db.execute("ROLLBACK")
            return False
        db.execute("""UPDATE nexo_command_requests SET status='revoked'
                      WHERE request_id=?""",(request_id,))
        audit_append(db, event="cancelled", device_id=device,
                     request_id=request_id, task_id=task_id, job_id=job_id,
                     payload_sha256=audit_digest({
                         "argv": json.loads(argv_json), "workdir": workdir,
                         "timeout_seconds": timeout}))
    db.execute("COMMIT")
    return True


def result(db, request_id):
    try:
        request_id = str(uuid.UUID(request_id))
    except (TypeError,ValueError):
        return {"error": "Invalid request ID"}
    init(db)
    _ensure_job_table(db)
    row = db.execute("""SELECT r.task_id,r.status,r.job_id,j.state,j.result
        FROM nexo_command_requests r
        LEFT JOIN nexo_file_jobs j ON j.job_id=r.job_id
        WHERE r.request_id=?""",(request_id,)).fetchone()
    if not row:
        return {"error":"Unknown command request"}
    task, status, job_id, job_state, job_result = row
    if status == "pending":
        return {"task_id":task,"status":"pending owner approval"}
    if status in ("rejected","revoked"):
        return {"task_id":task,"status":status}
    if job_state == "done":
        try:
            payload = json.loads(job_result or "{}")
        except (ValueError,TypeError):
            payload = {"error":"Malformed agent result"}
        return {"task_id":task,"status":"done","result":payload}
    if job_state in ("queued","claimed","expired"):
        return {"task_id":task,"status":job_state}
    return {"task_id":task,"status":"unavailable or expired"}
