"""Transient job queue for a resident NEXO Remote terminal agent.

The agent inherits the OS identity chosen by its local service/task launcher.
Shells inherit that identity. The Gateway never elevates privileges and never
stores a reusable administrator credential.
"""
from contextlib import closing
import hashlib
import hmac
import json
import os
import time
import uuid

from device_registry import connection, token_hash

ENABLED = os.environ.get("NEXO_REMOTE_TERMINAL_ENABLED", "no").lower() == "yes"
ACTIONS = frozenset({"start", "read", "input", "interrupt", "resize", "close"})
MAX_INPUT_BYTES = 16_384
MAX_RESULT_BYTES = 64_000
WAIT_SECONDS = 8
AGENT_STALE_SECONDS = 12
JOB_STALE_SECONDS = 20
CAPACITY_BATCH = 4


def _capacity_task(device, instance, generation):
    digest = hashlib.sha256(
        (device + ":" + instance + ":" + str(generation)).encode("ascii")
    ).hexdigest()
    return "terminal-capacity-" + digest[:40]



def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_remote_agents (
        device_id TEXT PRIMARY KEY,
        instance_id TEXT NOT NULL,
        launcher_user TEXT NOT NULL,
        platform TEXT NOT NULL,
        shell TEXT NOT NULL,
        pid INTEGER NOT NULL,
        started_at INTEGER NOT NULL,
        last_seen INTEGER NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_terminal_jobs (
        job_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        instance_id TEXT NOT NULL,
        action TEXT NOT NULL,
        payload TEXT NOT NULL,
        state TEXT NOT NULL,
        created INTEGER NOT NULL,
        result TEXT,
        completed INTEGER
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_terminal_capacity (
        device_id TEXT NOT NULL,
        instance_id TEXT NOT NULL,
        generation INTEGER NOT NULL,
        updated INTEGER NOT NULL,
        PRIMARY KEY(device_id,instance_id)
    )""")


def _auth(db, device_id, secret):
    row = db.execute(
        "SELECT secret_hash,revoked FROM devices WHERE device_id=?", (device_id,)
    ).fetchone()
    return bool(row and not row[1] and
                hmac.compare_digest(row[0], token_hash(secret)))


def _uuid(value):
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        return ""


def heartbeat(device_id, secret, *, instance_id, launcher_user,
              platform, shell, pid):
    """Register one foreground terminal agent instance."""
    if not ENABLED:
        return False
    instance_id = _uuid(instance_id)
    if not instance_id:
        return False
    if (not isinstance(launcher_user, str) or not launcher_user.strip()
            or not isinstance(platform, str) or not platform.strip()
            or not isinstance(shell, str) or not shell.strip()
            or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0):
        return False
    now = int(time.time())
    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        if not _auth(db, device_id, secret):
            db.execute("ROLLBACK")
            return False
        previous = db.execute(
            "SELECT instance_id,started_at FROM nexo_remote_agents WHERE device_id=?",
            (device_id,)
        ).fetchone()
        started = previous[1] if previous and previous[0] == instance_id else now
        db.execute("""INSERT INTO nexo_remote_agents
            (device_id,instance_id,launcher_user,platform,shell,pid,started_at,last_seen)
            VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(device_id) DO UPDATE SET
              instance_id=excluded.instance_id,
              launcher_user=excluded.launcher_user,
              platform=excluded.platform,
              shell=excluded.shell,
              pid=excluded.pid,
              started_at=excluded.started_at,
              last_seen=excluded.last_seen""",
            (device_id, instance_id, launcher_user[:80], platform[:40],
             shell[:240], pid, started, now))
        # A newly launched foreground agent must never inherit jobs from an
        # older terminal process.
        db.execute("""UPDATE nexo_terminal_jobs SET state='expired'
                      WHERE device_id=? AND instance_id<>? AND state='queued'""",
                   (device_id, instance_id))
        db.execute("COMMIT")
        return True


def agents():
    if not ENABLED:
        return {"enabled": False, "agents": []}
    now = int(time.time())
    with closing(connection()) as db:
        init(db)
        rows = db.execute("""SELECT a.device_id,d.hostname,a.instance_id,
                            a.launcher_user,a.platform,a.shell,a.pid,
                            a.started_at,a.last_seen
                            FROM nexo_remote_agents a
                            JOIN devices d ON d.device_id=a.device_id
                            WHERE d.revoked=0 ORDER BY a.last_seen DESC""").fetchall()
    return {"enabled": True, "agents": [{
        "device_id": row[0], "name": row[1], "instance_id": row[2],
        "launcher_user": row[3], "platform": row[4], "shell": row[5],
        "pid": row[6], "started_at": row[7], "last_seen": row[8],
        "status": "online" if now - row[8] <= AGENT_STALE_SECONDS else "offline",
    } for row in rows]}


def _pick(device_id=""):
    now = int(time.time())
    with closing(connection()) as db:
        init(db)
        if device_id:
            row = db.execute("""SELECT device_id,instance_id FROM nexo_remote_agents
                                WHERE device_id=? AND last_seen>=?""",
                             (device_id, now - AGENT_STALE_SECONDS)).fetchone()
            if not row:
                raise ValueError("NEXO Remote não está ativo nesse dispositivo")
            return row
        rows = db.execute("""SELECT device_id,instance_id FROM nexo_remote_agents
                             WHERE last_seen>=? ORDER BY last_seen DESC""",
                          (now - AGENT_STALE_SECONDS,)).fetchall()
    if len(rows) != 1:
        raise ValueError("Informe device_id: é necessário exatamente um NEXO Remote online")
    return rows[0]


def _payload(action, *, session_id="", data="", rows=0, cols=0):
    session_id = _uuid(session_id) if session_id else ""
    if action == "start":
        if session_id or data:
            raise ValueError("Start não aceita session_id ou input")
        return {}
    if not session_id:
        raise ValueError("session_id inválido")
    if action == "input":
        if not isinstance(data, str) or not data:
            raise ValueError("Input vazio ou inválido")
        if len(data.encode("utf-8")) > MAX_INPUT_BYTES:
            raise ValueError("Input excede 16 KB")
        return {"session_id": session_id, "data": data}
    if action == "resize":
        if (isinstance(rows, bool) or isinstance(cols, bool)
                or not isinstance(rows, int) or not isinstance(cols, int)
                or not 10 <= rows <= 200 or not 20 <= cols <= 400):
            raise ValueError("Tamanho de terminal inválido")
        return {"session_id": session_id, "rows": rows, "cols": cols}
    if data:
        raise ValueError("Ação não aceita input")
    return {"session_id": session_id}


def queue_and_wait(action, device_id="", **kwargs):
    if not ENABLED:
        return {"error": "NEXO Remote terminal está desativado no Gateway"}
    if action not in ACTIONS:
        return {"error": "Ação de terminal inválida"}
    try:
        payload = _payload(action, **kwargs)
        device, instance = _pick(device_id)
    except ValueError as exc:
        return {"error": str(exc)}

    # A root-launched agent is an independent, explicitly enrolled device.
    # Never forward a start/input without a fresh owner WebAuthn lease.
    from root_sessions import enabled_device, require as require_root, lease_expiry
    # A root-launched agent must NEVER fall through as an ordinary device if
    # the privileged device allowlist is absent or misconfigured.
    with closing(connection()) as db:
        agent=db.execute("""SELECT launcher_user FROM nexo_remote_agents
            WHERE device_id=? AND instance_id=?""",(device,instance)).fetchone()
    if agent and agent[0]=="root" and not enabled_device(device):
        return {"error":"Agente root bloqueado: WebAuthn nao configurado"}
    if enabled_device(device):
        if action in ("start","input","interrupt","resize"):
            gate=require_root(device,instance)
            if gate: return gate
        if action=="read" and not lease_expiry(device,instance):
            return {"error":"Autorizacao root expirada; feche a sessao"}
        if action=="start":
            payload["expires_at"]=lease_expiry(device,instance)

    # Grant one new batch only for the generation and resident agent
    # explicitly approved by the owner. Never close existing shells.
    quota_task = ""
    if action == "start":
        from task_approvals import exact_task_approved
        with closing(connection()) as quota_db:
            init(quota_db)
            quota_row = quota_db.execute("""SELECT generation FROM nexo_terminal_capacity
                WHERE device_id=? AND instance_id=?""",
                (device,instance)).fetchone()
            if quota_row:
                candidate = _capacity_task(device,instance,quota_row[0])
                if exact_task_approved(
                        quota_db,device_id=device,task_id=candidate,
                        operation="terminal_capacity"):
                    payload["capacity_renewal_generation"] = quota_row[0]
                    quota_task = candidate

    decision=None
    approval_task=""
    if action=="input":
        from terminal_policy import classify, approval_task_id
        try:
            decision=classify(payload["data"])
        except ValueError as exc:
            return {"error":str(exc)}
        if decision["risk"]!="normal":
            approval_task=approval_task_id(
                device,instance,payload["session_id"],decision["command_sha256"])
            from task_approvals import exact_task_approved
            with closing(connection()) as db:
                approved=exact_task_approved(
                    db,device_id=device,task_id=approval_task,
                    operation="terminal_critical")
            if not approved:
                from approval_portal import queue_request
                preview=decision["redacted"].replace("\r"," ").replace(
                    "\n"," ⏎ ").strip()[:210]
                request=queue_request(
                    device_id=device,task_id=approval_task,
                    description=("NEXO Remote ["+decision["risk"]+
                                 "] — "+preview),
                    operations=["terminal_critical"],valid_minutes=5)
                if request.get("error"):
                    return request
                from terminal_audit import append as audit_append
                with closing(connection()) as db:
                    db.execute("BEGIN IMMEDIATE")
                    audit_append(
                        db,event="approval_requested",device_id=device,
                        instance_id=instance,session_id=payload["session_id"],
                        risk=decision["risk"],
                        command_sha256=decision["command_sha256"],
                        command_redacted=decision["redacted"])
                    db.execute("COMMIT")
                return {
                    "status":"approval_required",
                    "risk":decision["risk"],
                    "request_id":request["request_id"],
                    "owner_url":request["owner_url"],
                    "command_sha256":decision["command_sha256"],
                    "note":"O comando não foi enviado ao terminal."
                }

    job_id = str(uuid.uuid4())
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    now = int(time.time())
    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        db.execute("""UPDATE nexo_terminal_jobs SET state='expired'
                      WHERE state='queued' AND created<?""",
                   (now - JOB_STALE_SECONDS,))
        pending = db.execute("""SELECT COUNT(*) FROM nexo_terminal_jobs
                                WHERE device_id=? AND instance_id=?
                                  AND state IN ('queued','claimed')""",
                             (device, instance)).fetchone()[0]
        if pending >= 8:
            db.execute("ROLLBACK")
            return {"error": "Fila do terminal ocupada"}
        if decision and decision["risk"]!="normal":
            from task_approvals import exact_task_approved, revoke_task
            if not exact_task_approved(
                    db,device_id=device,task_id=approval_task,
                    operation="terminal_critical"):
                db.execute("ROLLBACK")
                return {"error":"A aprovação do comando crítico expirou"}
        db.execute("""INSERT INTO nexo_terminal_jobs
            (job_id,device_id,instance_id,action,payload,state,created)
            VALUES(?,?,?,?,?,'queued',?)""",
            (job_id, device, instance, action, raw, now))
        if decision:
            from terminal_audit import append as audit_append
            audit_append(
                db,event=("approval_consumed" if decision["risk"]!="normal"
                          else "queued"),
                device_id=device,instance_id=instance,
                session_id=payload["session_id"],risk=decision["risk"],
                command_sha256=decision["command_sha256"],
                command_redacted=decision["redacted"])
            if decision["risk"]!="normal":
                # One owner approval == one exact forwarding of this command.
                revoke_task(db,device_id=device,task_id=approval_task)
        db.execute("COMMIT")

    until = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < until:
        with closing(connection()) as db:
            init(db)
            row = db.execute(
                "SELECT state,result FROM nexo_terminal_jobs WHERE job_id=?",
                (job_id,)
            ).fetchone()
            if row and row[0] == "done":
                try:
                    result = json.loads(row[1] or "{}")
                except (TypeError, ValueError):
                    result = {"error": "Resposta inválida do NEXO Remote"}
                db.execute("DELETE FROM nexo_terminal_jobs WHERE job_id=?", (job_id,))
                if decision:
                    result.setdefault("risk",decision["risk"])
                    result.setdefault("command_sha256",decision["command_sha256"])
                if action == "start" and result.get("status") == "capacity_exhausted":
                    generation = result.get("generation")
                    if type(generation) is not int or not 0 <= generation <= 1000000:
                        return {"error": "Resposta de cota do agente invalida"}
                    with closing(connection()) as quota_db:
                        init(quota_db)
                        quota_db.execute("""INSERT INTO nexo_terminal_capacity
                            (device_id,instance_id,generation,updated) VALUES(?,?,?,?)
                            ON CONFLICT(device_id,instance_id) DO UPDATE SET
                            generation=excluded.generation, updated=excluded.updated""",
                            (device,instance,generation,int(time.time())))
                    from approval_portal import queue_request
                    request = queue_request(
                        device_id=device,
                        task_id=_capacity_task(device,instance,generation),
                        description=("Renovar mais " + str(CAPACITY_BATCH) +
                                     " terminais NEXO neste dispositivo; "
                                     "nao fecha sessoes nem eleva privilegios."),
                        operations=["terminal_capacity"],valid_minutes=5)
                    if request.get("error"):
                        return request
                    return {
                        "status":"approval_required",
                        "request_id":request["request_id"],
                        "owner_url":request["owner_url"],
                        "active_sessions":result.get("active_sessions"),
                        "session_limit":result.get("session_limit"),
                        "note":"Uma autorizacao por lote; aprove e repita start_terminal.",
                    }
                if action == "start" and result.get("capacity_renewed") is True:
                    if not quota_task or type(result.get("generation")) is not int:
                        return {"error":"Renovacao sem concessao valida"}
                    from task_approvals import revoke_task
                    from terminal_audit import append as audit_append
                    with closing(connection()) as quota_db:
                        quota_db.execute("BEGIN IMMEDIATE")
                        revoke_task(quota_db,device_id=device,task_id=quota_task)
                        audit_append(
                            quota_db,event="approval_consumed",
                            device_id=device,instance_id=instance,
                            session_id=result["session_id"],risk="normal",
                            command_sha256=hashlib.sha256(quota_task.encode()).hexdigest(),
                            command_redacted="[owner approved +4 terminal sessions]")
                        quota_db.execute("COMMIT")
                return result
        time.sleep(0.15)

    with closing(connection()) as db:
        init(db)
        db.execute("""UPDATE nexo_terminal_jobs SET state='expired'
                      WHERE job_id=? AND state IN ('queued','claimed')""", (job_id,))
    return {"error": "NEXO Remote não respondeu a tempo", "job_id": job_id}


def claim(device_id, secret, instance_id):
    instance_id = _uuid(instance_id)
    if not ENABLED or not instance_id:
        return None
    now = int(time.time())
    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        if not _auth(db, device_id, secret):
            db.execute("ROLLBACK")
            return None
        agent = db.execute("""SELECT last_seen,launcher_user FROM nexo_remote_agents
                              WHERE device_id=? AND instance_id=?""",
                           (device_id, instance_id)).fetchone()
        if not agent or now - agent[0] > AGENT_STALE_SECONDS:
            db.execute("ROLLBACK")
            return None
        # Root terminal access still requires a live WebAuthn lease.
        # Only fixed-schema READ-ONLY docker_query jobs bypass the root
        # terminal lease. docker_mutate additionally needs an active WebAuthn
        # root lease, validated again on claim.
        broker_only = False
        if agent[1] == "root":
            from root_sessions import enabled_device, valid as valid_root
            if not enabled_device(device_id):
                db.execute("COMMIT")
                return {}
            broker_only = not valid_root(db,device_id,instance_id)
        db.execute("""UPDATE nexo_terminal_jobs SET state='expired'
                      WHERE device_id=? AND state='queued' AND created<?""",
                   (device_id, now - JOB_STALE_SECONDS))
        if broker_only:
            row = db.execute("""SELECT job_id,action,payload FROM nexo_terminal_jobs
                WHERE device_id=? AND instance_id=? AND state='queued'
                  AND action='docker_query'
                ORDER BY created,job_id LIMIT 1""",
                (device_id,instance_id)).fetchone()
        else:
            row = db.execute("""SELECT job_id,action,payload FROM nexo_terminal_jobs
                WHERE device_id=? AND instance_id=? AND state='queued'
                ORDER BY created,job_id LIMIT 1""",
                (device_id,instance_id)).fetchone()
        if not row:
            db.execute("COMMIT")
            return {}
        db.execute("UPDATE nexo_terminal_jobs SET state='claimed' WHERE job_id=?",
                   (row[0],))
        db.execute("COMMIT")
        return {"job_id": row[0], "action": row[1], **json.loads(row[2])}


def complete(device_id, secret, instance_id, job_id, result):
    if not ENABLED or not isinstance(result, dict):
        return False
    instance_id = _uuid(instance_id)
    job_id = _uuid(job_id)
    if not instance_id or not job_id:
        return False
    try:
        raw = json.dumps(result, ensure_ascii=False)
    except (TypeError, ValueError):
        return False
    if len(raw.encode("utf-8")) > MAX_RESULT_BYTES:
        return False
    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        if not _auth(db, device_id, secret):
            db.execute("ROLLBACK")
            return False
        changed = db.execute("""UPDATE nexo_terminal_jobs
            SET state='done',result=?,completed=?
            WHERE job_id=? AND device_id=? AND instance_id=? AND state='claimed'""",
            (raw, int(time.time()), job_id, device_id, instance_id)).rowcount
        if changed != 1:
            db.execute("ROLLBACK")
            return False
        # A queued input does not prove agent delivery. Record only an
        # acknowledged write to remote stdin; never persist shell output.
        row = db.execute("""SELECT action,payload FROM nexo_terminal_jobs
            WHERE job_id=? AND device_id=? AND instance_id=?""",
            (job_id, device_id, instance_id)).fetchone()
        if row and row[0] == "input":
            from terminal_policy import classify
            from terminal_audit import append as audit_append
            payload = json.loads(row[1])
            command = payload["data"]
            decision = classify(command)
            accepted = result.get("accepted_bytes")
            delivered = (type(accepted) is int and
                         accepted == len(command.encode("utf-8")))
            audit_append(
                db, event="input_delivered" if delivered else "input_rejected",
                device_id=device_id, instance_id=instance_id,
                session_id=payload["session_id"], risk=decision["risk"],
                command_sha256=decision["command_sha256"],
                command_redacted="[remote stdin accepted]" if delivered
                                 else "[remote stdin not fully accepted]")
        db.execute("COMMIT")
        return True
