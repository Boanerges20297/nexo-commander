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
INPUT_IDLE_SECONDS = 300
RESULT_RECOVERY_SECONDS = 300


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
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_terminal_input_activity (
        device_id TEXT PRIMARY KEY,
        instance_id TEXT NOT NULL,
        last_input_at INTEGER NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_terminal_recovery (
        job_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        instance_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        result_digest TEXT
    )""")
    db.execute("""CREATE INDEX IF NOT EXISTS nexo_terminal_recovery_expiry
                  ON nexo_terminal_recovery(expires_at)""")
def _purge_recovery(db, now):
    # Transient data belongs only to an unrevoked current identity.
    invalid = """SELECT r.job_id FROM nexo_terminal_recovery r
        WHERE r.expires_at<=? OR NOT EXISTS (
            SELECT 1 FROM devices d JOIN nexo_remote_agents a ON a.device_id=d.device_id
            WHERE d.device_id=r.device_id AND d.revoked=0
                AND a.instance_id=r.instance_id AND a.launcher_user<>'root')"""
    db.execute("DELETE FROM nexo_terminal_jobs WHERE job_id IN ("+invalid+")", (now,))
    db.execute("DELETE FROM nexo_terminal_recovery WHERE job_id IN ("+invalid+")", (now,))
def _result_digest(result):
    raw = json.dumps(result, sort_keys=True, ensure_ascii=False,
                     separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
def _input_window_deadline(db, device_id, instance_id, now):
    """Only acknowledged input opens or renews the ordinary input window."""
    row = db.execute("""SELECT last_input_at FROM nexo_terminal_input_activity
                        WHERE device_id=? AND instance_id=?""",
                     (device_id, instance_id)).fetchone()
    return row[0] + INPUT_IDLE_SECONDS if row and 0 <= now-row[0] < INPUT_IDLE_SECONDS else None
def _input_window_active(db, device_id, instance_id, now):
    return _input_window_deadline(db, device_id, instance_id, now) is not None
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
        _purge_recovery(db, now)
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
                            a.started_at,a.last_seen,i.last_input_at
                            FROM nexo_remote_agents a
                            JOIN devices d ON d.device_id=a.device_id
                            LEFT JOIN nexo_terminal_input_activity i
                              ON i.device_id=a.device_id AND i.instance_id=a.instance_id
                            WHERE d.revoked=0 ORDER BY a.last_seen DESC""").fetchall()
    from root_sessions import enabled_device
    return {"enabled": True, "agents": [{
        "device_id": row[0], "name": row[1], "instance_id": row[2],
        "launcher_user": row[3], "platform": row[4], "shell": row[5],
        "pid": row[6], "started_at": row[7], "last_seen": row[8],
        "status": "online" if now - row[8] <= AGENT_STALE_SECONDS else "offline",
        "input_authorization": (
            "privileged_lease" if row[3]=="root" or enabled_device(row[0])
            else "active" if row[9] is not None and 0 <= now-row[9] < INPUT_IDLE_SECONDS
            else "locked"),
    } for row in rows]}


def _pick(device_id=""):
    now = int(time.time())
    with closing(connection()) as db:
        init(db)
        if device_id:
            row = db.execute("""SELECT a.device_id,a.instance_id FROM nexo_remote_agents a
                                JOIN devices d ON d.device_id=a.device_id
                                WHERE a.device_id=? AND a.last_seen>=? AND d.revoked=0""",
                             (device_id, now - AGENT_STALE_SECONDS)).fetchone()
            if not row:
                raise ValueError("NEXO Remote não está ativo nesse dispositivo")
            return row
        rows = db.execute("""SELECT a.device_id,a.instance_id FROM nexo_remote_agents a
                             JOIN devices d ON d.device_id=a.device_id
                             WHERE a.last_seen>=? AND d.revoked=0 ORDER BY a.last_seen DESC""",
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
    privileged = enabled_device(device)
    if privileged:
        if action in ("start","input","interrupt","resize"):
            gate=require_root(device,instance)
            if gate: return gate
        if action=="read" and not lease_expiry(device,instance):
            return {"error":"Autorizacao root expirada; feche a sessao"}
        if action=="start":
            payload["expires_at"]=lease_expiry(device,instance)

    decision=None
    approval_task=""
    idle_locked=False
    if action=="input":
        from terminal_policy import classify, approval_task_id
        try:
            decision=classify(payload["data"])
        except ValueError as exc:
            return {"error":str(exc)}
        if not privileged:
            with closing(connection()) as db:
                init(db)
                idle_locked = not _input_window_active(
                    db, device, instance, int(time.time()))
        if decision["risk"]!="normal" or idle_locked:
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
                    description=("NEXO Remote ["+("inatividade / " if idle_locked else "")+decision["risk"]+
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
                    "reason":"idle_authorization" if idle_locked else "command_risk",
                    "risk":decision["risk"],
                    "request_id":request["request_id"],
                    "owner_url":request["owner_url"],
                    "command_sha256":decision["command_sha256"],
                    "note":"O comando não foi enviado ao terminal."
                }

    job_id = str(uuid.uuid4())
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
        if decision and not privileged:
            if approval_task:
                payload["_input_authorization"] = "owner_approved"
            else:
                deadline = _input_window_deadline(db, device, instance, int(time.time()))
                if deadline is None:
                    db.execute("ROLLBACK")
                    return {"status":"authorization_expired",
                            "error":"Autorizacao de entrada expirou; solicite novamente o comando.",
                            "note":"O comando nao foi enviado ao terminal."}
                payload["_input_authorization"] = "idle_window"
                payload["_input_deadline"] = deadline
        if approval_task:
            from task_approvals import exact_task_approved, revoke_task
            if not exact_task_approved(
                    db,device_id=device,task_id=approval_task,
                    operation="terminal_critical"):
                db.execute("ROLLBACK")
                return {"error":"A aprovação do comando crítico expirou"}
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        db.execute("""INSERT INTO nexo_terminal_jobs
            (job_id,device_id,instance_id,action,payload,state,created)
            VALUES(?,?,?,?,?,'queued',?)""",
            (job_id, device, instance, action, raw, now))
        if not privileged:
            db.execute("""INSERT INTO nexo_terminal_recovery
                (job_id,device_id,instance_id,expires_at) VALUES(?,?,?,?)""",
                (job_id,device,instance,now+RESULT_RECOVERY_SECONDS))
        if decision:
            from terminal_audit import append as audit_append
            audit_append(
                db,event=("approval_consumed" if approval_task
                          else "queued"),
                device_id=device,instance_id=instance,
                session_id=payload["session_id"],risk=decision["risk"],
                command_sha256=decision["command_sha256"],
                command_redacted=decision["redacted"])
            if approval_task:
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
                return result
        time.sleep(0.15)

    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT state,result FROM nexo_terminal_jobs WHERE job_id=?",
                         (job_id,)).fetchone()
        if not privileged and row and row[0] == "done":
            result = json.loads(row[1] or "{}")
            db.execute("DELETE FROM nexo_terminal_jobs WHERE job_id=?", (job_id,))
            db.execute("COMMIT")
            if decision:
                result.setdefault("risk",decision["risk"])
                result.setdefault("command_sha256",decision["command_sha256"])
            return result
        if not privileged and row and row[0] == "claimed":
            db.execute("COMMIT")
            return {"status":"pending_result","job_id":job_id,"device_id":device,
                    "note":"Entrega incerta. Consulte get_terminal_result; nao reenvie o comando."}
        if not privileged:
            db.execute("""UPDATE nexo_terminal_jobs SET state='expired',payload='{}'
                          WHERE job_id=? AND state='queued'""",(job_id,))
        else:
            db.execute("""UPDATE nexo_terminal_jobs SET state='expired'
                          WHERE job_id=? AND state IN ('queued','claimed')""",(job_id,))
        db.execute("COMMIT")
    if not privileged and row and row[0] in ("queued","expired"):
        return {"status":"not_delivered","job_id":job_id,"device_id":device,
                "error":"Operacao nao entregue antes do prazo."}
    return {"error": "NEXO Remote nao respondeu a tempo", "job_id": job_id}
def get_terminal_result(device_id, job_id):
    """Owner-only MCP result lookup. Never queues or executes a command."""
    if not ENABLED:
        return {"error":"NEXO Remote desativado"}
    device_id, job_id = _uuid(device_id), _uuid(job_id)
    if not device_id or not job_id:
        return {"error":"Identificadores invalidos"}
    from root_sessions import enabled_device
    now = int(time.time())
    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        _purge_recovery(db, now)
        row = db.execute("""SELECT j.state,j.result,r.result_digest
            FROM nexo_terminal_recovery r
            JOIN nexo_remote_agents a ON a.device_id=r.device_id AND a.instance_id=r.instance_id
            JOIN devices d ON d.device_id=r.device_id AND d.revoked=0
            LEFT JOIN nexo_terminal_jobs j ON j.job_id=r.job_id
            WHERE r.device_id=? AND r.job_id=? AND a.launcher_user<>'root'""",
            (device_id,job_id)).fetchone()
        db.execute("COMMIT")
    if enabled_device(device_id) or not row:
        return {"status":"unavailable","error":"Resultado indisponivel, expirado ou nao autorizado.",
                "note":"Nao conclua que a operacao nao foi executada."}
    if row[0] == "done":
        return {"status":"completed","job_id":job_id,"result":json.loads(row[1] or "{}")}
    if row[0] == "claimed":
        return {"status":"pending_result","job_id":job_id,
                "note":"Entrega incerta. Nao reenvie o comando."}
    if row[0] in ("queued","expired"):
        return {"status":"not_delivered" if row[0]=="expired" else "queued","job_id":job_id}
    if row[2]:
        return {"status":"acknowledged","job_id":job_id,
                "note":"Resposta ja recolhida; conteudo nao retido."}
    return {"status":"unavailable","job_id":job_id}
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
        payload = json.loads(row[2])
        if row[1] == "input":
            from root_sessions import enabled_device
            if agent[1] != "root" and not enabled_device(device_id):
                mode = payload.get("_input_authorization")
                deadline = payload.get("_input_deadline")
                current_time = int(time.time())
                allowed = mode == "owner_approved" or (
                    mode == "idle_window" and type(deadline) is int
                    and current_time < deadline
                    and _input_window_active(db, device_id, instance_id, current_time))
                if not allowed:
                    from terminal_policy import classify
                    from terminal_audit import append as audit_append
                    decision = classify(payload["data"])
                    result = {"status":"authorization_expired",
                              "error":"Autorizacao de entrada expirou na fila.",
                              "note":"O comando nao foi enviado ao terminal."}
                    db.execute("""UPDATE nexo_terminal_jobs SET state='done',
                        payload='{}',result=?,completed=? WHERE job_id=? AND state='queued'""",
                        (json.dumps(result),current_time,row[0]))
                    audit_append(db,event="blocked",device_id=device_id,
                        instance_id=instance_id,session_id=payload["session_id"],
                        risk=decision["risk"],command_sha256=decision["command_sha256"],
                        command_redacted="[input authorization expired before delivery]")
                    db.execute("COMMIT")
                    return {}
        recovery = db.execute("""SELECT 1 FROM nexo_terminal_recovery
            WHERE job_id=? AND device_id=? AND instance_id=? AND expires_at>?""",
            (row[0],device_id,instance_id,int(time.time()))).fetchone()
        db.execute("UPDATE nexo_terminal_jobs SET state='claimed' WHERE job_id=?",
                   (row[0],))
        db.execute("COMMIT")
        payload.pop("_input_authorization",None)
        payload.pop("_input_deadline",None)
        # Recovery is a transport capability, not an authorization grant.
        if recovery and agent[1] != "root":
            from root_sessions import enabled_device
            if not enabled_device(device_id):
                payload["_recover_result"] = True
                if row[1] == "start":
                    payload["_preserve_session"] = True
        return {"job_id": row[0], "action": row[1], **payload}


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
        recovery = db.execute("""SELECT result_digest,expires_at FROM nexo_terminal_recovery
            WHERE job_id=? AND device_id=? AND instance_id=?""",
            (job_id,device_id,instance_id)).fetchone()
        digest = None
        if recovery:
            from root_sessions import enabled_device
            current = db.execute("""SELECT launcher_user FROM nexo_remote_agents
                WHERE device_id=? AND instance_id=?""",(device_id,instance_id)).fetchone()
            if (not current or current[0]=="root" or enabled_device(device_id)
                    or recovery[1]<=int(time.time())):
                db.execute("ROLLBACK")
                return False
            try:
                digest = _result_digest(result)
            except (TypeError,ValueError):
                db.execute("ROLLBACK")
                return False
            if recovery[0]:
                db.execute("COMMIT")
                return hmac.compare_digest(recovery[0],digest)
        changed = db.execute("""UPDATE nexo_terminal_jobs
            SET state='done',result=?,completed=?
            WHERE job_id=? AND device_id=? AND instance_id=? AND state='claimed'""",
            (raw, int(time.time()), job_id, device_id, instance_id)).rowcount
        if changed != 1:
            db.execute("ROLLBACK")
            return False
        if digest:
            db.execute("UPDATE nexo_terminal_recovery SET result_digest=? WHERE job_id=?",
                       (digest,job_id))
        # A queued input does not prove agent delivery. Record only an
        # acknowledged write to remote stdin. The durable audit is redacted.
        row = db.execute("""SELECT action,payload,created FROM nexo_terminal_jobs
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
                         accepted == len(command.encode("utf-8")) and
                         not result.get("error") and
                         result.get("session_id") == payload["session_id"])
            if delivered:
                from root_sessions import enabled_device
                current = db.execute("""SELECT launcher_user FROM nexo_remote_agents
                    WHERE device_id=? AND instance_id=?""",
                    (device_id, instance_id)).fetchone()
                if current and current[0] != "root" and not enabled_device(device_id):
                    # Dispatch time, not a delayed acknowledgement time:
                    # a late result cannot create a fresh window.
                    db.execute("""INSERT INTO nexo_terminal_input_activity
                        (device_id,instance_id,last_input_at) VALUES(?,?,?)
                        ON CONFLICT(device_id) DO UPDATE SET
                        instance_id=excluded.instance_id,
                        last_input_at=CASE
                            WHEN instance_id=excluded.instance_id
                            THEN MAX(last_input_at,excluded.last_input_at)
                            ELSE excluded.last_input_at END""",
                        (device_id, instance_id, row[2]))
            audit_append(
                db, event="input_delivered" if delivered else "input_rejected",
                device_id=device_id, instance_id=instance_id,
                session_id=payload["session_id"], risk=decision["risk"],
                command_sha256=decision["command_sha256"],
                command_redacted="[remote stdin accepted]" if delivered
                                 else "[remote stdin not fully accepted]")
        if digest:
            db.execute("UPDATE nexo_terminal_jobs SET payload='{}' WHERE job_id=?",(job_id,))
        db.execute("COMMIT")
        return True
