"""Authenticated, bounded MCP -> VPN-agent file jobs.

Owner identity is verified by MCP OAuth. The notebook agent can claim only its
own device jobs by presenting its device-specific secret over WireGuard.
"""
from contextlib import contextmanager, closing
import hashlib
import hmac
import json
import re
import time
import uuid

from device_registry import connection, list_devices, token_hash

BROKER_OPS=frozenset(("broker_prepare","broker_prove"))
READONLY_OPS=frozenset(("readonly_prepare","readonly_complete"))
ALLOWED=frozenset(("list_dir","read_text","write_text","patch_text",
                   "run_process","search_files")) | BROKER_OPS | READONLY_OPS
MAX_REQUEST_BYTES=100_000
MAX_RESULT_BYTES=27_000
WAIT_SECONDS=25
# Signed-plan origin leases are valid for only 10 seconds at the broker.
# Never leave these jobs waiting in the ordinary 25-second device queue.
READONLY_WAIT_SECONDS=7
HEX=re.compile(r"^[0-9a-f]{64}$")


@contextmanager
def db_open():
    # SQLite's 'with connection:' does not close the file handle on Windows.
    with closing(connection()) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS nexo_file_jobs (
            job_id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL,
            task TEXT NOT NULL,
            state TEXT NOT NULL,
            created INTEGER NOT NULL,
            result TEXT,
            completed INTEGER
        )""")
        yield db


def authenticate(db, device_id, secret):
    row=db.execute(
        "SELECT secret_hash, revoked FROM devices WHERE device_id=?",
        (device_id,)
    ).fetchone()
    return bool(row and not row[1] and
                hmac.compare_digest(row[0],token_hash(secret)))


def pick_device(wanted):
    # Do not route Desktop/Projetos operations to legacy NEXO/source agents.
    found=[d for d in list_devices() if d["status"]=="online" and str(d.get("agent_version","")).startswith(("0.3.","0.4.","linux-0.4."))]
    if wanted:
        if not any(d["id"]==wanted for d in found):
            raise ValueError("Dispositivo offline ou agente anterior a 0.3.0")
        return wanted
    if len(found)!=1:
        raise ValueError("Necessario agente Windows 0.3.0 online em list_devices")
    return found[0]["id"]


def queue_and_wait(operation, path, device_id="", **kwargs):
    if operation not in ALLOWED:
        return {"error":"Operacao nao permitida"}
    if not isinstance(path,str) or len(path)>240:
        return {"error":"Caminho invalido"}
    if operation in READONLY_OPS:
        from os import environ
        if environ.get("NEXO_READONLY_EXEC_ENABLED")!="yes":
            return {"error":"Read-only execution disabled in Gateway"}
        if path!="":
            return {"error":"Read-only operations cannot specify paths"}
        if operation=="readonly_prepare":
            if (set(kwargs)!={"envelope"} or
                    not isinstance(kwargs["envelope"],dict) or
                    set(kwargs["envelope"])!={"claims","signature"}):
                return {"error":"Invalid signed read-only plan"}
        elif (set(kwargs)!={"challenge_id","response","envelope"}
                or not isinstance(kwargs.get("response"),dict)
                or not isinstance(kwargs.get("envelope"),dict)):
            return {"error":"Invalid read-only assertion"}
        else:
            try:
                if str(uuid.UUID(kwargs["challenge_id"]))!=kwargs["challenge_id"]:
                    raise ValueError
            except (ValueError,TypeError,AttributeError):
                return {"error":"Invalid read-only challenge ID"}
    if operation in BROKER_OPS:
        if path!="":
            return {"error":"Maintenance WebAuthn jobs cannot contain file paths"}
        if operation=="broker_prepare":
            if set(kwargs)!={"plan_id","broker_device_id","requested_operation","target"}:
                return {"error":"Unexpected maintenance challenge parameters"}
            for key in ("plan_id","broker_device_id"):
                try:
                    if str(uuid.UUID(kwargs[key]))!=kwargs[key]:
                        raise ValueError
                except (ValueError,TypeError,AttributeError):
                    return {"error":"Invalid maintenance plan identifier"}
            scope=(kwargs.get("requested_operation"),kwargs.get("target"))
            if (not all(type(x) is str for x in scope)
                    or scope not in {
                       ("docker.restart","nexo-gateway"),
                       ("docker.restart","nexo-agent-hub"),
                       ("systemd.restart","nexo-linux-agent.service"),
                       ("git.fetch","nexo-commander")}):
                return {"error":"Maintenance challenge outside allowed scope"}
        elif operation=="broker_prove":
            if set(kwargs)!={"challenge_id","response"}:
                return {"error":"Unexpected maintenance assertion parameters"}
            try:
                if str(uuid.UUID(kwargs["challenge_id"]))!=kwargs["challenge_id"]:
                    raise ValueError
            except (TypeError,ValueError,AttributeError):
                return {"error":"Invalid maintenance challenge identifier"}
            if not isinstance(kwargs["response"],dict):
                return {"error":"Invalid WebAuthn assertion"}
    if operation in ("write_text","patch_text"):
        expected=kwargs.get("expected_sha256")
        if not isinstance(expected,str) or (expected!="NEW" and not HEX.fullmatch(expected)):
            return {"error":"Forneca expected_sha256 do read_file, ou NEW para criacao"}
    if operation=="search_files":
        query=kwargs.get("query")
        limit=kwargs.get("limit",30)
        if (not isinstance(query,str) or not 2 <= len(query) <= 80
                or "\x00" in query or "/" in query or "\\" in query or
                isinstance(limit,bool) or not isinstance(limit,int) or not 1 <= limit <= 50):
            return {"error":"Pesquisa ou limite invalido"}
    if operation=="run_process":
        argv=kwargs.get("argv")
        workdir=kwargs.get("workdir","")
        timeout=kwargs.get("timeout_seconds",10)
        if (not isinstance(argv,list) or not 1 <= len(argv) <= 32 or
                not all(isinstance(a,str) and 0 < len(a) <= 2000 and "\x00" not in a for a in argv)):
            return {"error":"Argumentos do processo invalidos"}
        if (not isinstance(workdir,str) or len(workdir)>240 or
                isinstance(timeout,bool) or not isinstance(timeout,int) or not 1<=timeout<=12):
            return {"error":"Diretorio ou timeout invalido"}
    if operation=="read_text":
        start=kwargs.get("start_line",1)
        if not isinstance(start,int) or isinstance(start,bool) or start<1:
            return {"error":"Linha inicial invalida"}
    try:
        device=pick_device(device_id)
    except ValueError as exc:
        return {"error":str(exc)}
    # Owner web approval is scoped ONLY to the Linux VPS agent.
    # Windows file edits use the Windows user's own Desktop/Projetos ACL,
    # path validation, CAS hashes and backups. No panel approval is required.
    # Never infer platform from client-submitted arguments.
    from device_registry import list_devices as registered_devices
    identity=next((entry for entry in registered_devices() if entry["id"]==device),None)
    if not identity:
        return {"error":"Device identity unavailable"}
    platform=str(identity.get("platform","")).casefold()
    if platform not in ("linux","windows"):
        return {"error":"Unsupported device platform"}
    if operation=="run_process":
        from process_policy import approved, approved_windows_django_test
        exact_django_test=approved_windows_django_test(
            argv,kwargs.get("workdir",""),platform)
        diagnostic=approved(argv,platform=platform)
        if not diagnostic and not exact_django_test:
            return {"error":"Comando fora da lista permitida. Para Django no STI: "
                            "somos-o-enigma-web, modulo tests.test_*, "
                            "--settings=config.settings.test --noinput. "
                            "O controle local 'nexo control on' tambem e obrigatorio."}

    if operation in BROKER_OPS | READONLY_OPS:
        if platform!="linux" or identity.get("name")!="bta":
            return {"error":"Maintenance owner-proof bridge is VPS-only"}
        if operation=="broker_prepare" and kwargs["broker_device_id"]!=device:
            return {"error":"Maintenance challenge device mismatch"}
    approval_token=kwargs.pop("approval_token",None)
    task_id=kwargs.pop("task_id",None)
    # Windows process jobs additionally require the *local* opt-in
    # ("nexo control on") inside remote_process.py. The web owner panel
    # must not be a prerequisite on Windows.
    approval_needed=(platform=="linux" and
                     operation in ("write_text","patch_text","run_process"))
    if approval_needed:
        from task_approvals import authorize, active_task
        with db_open() as approval_db:
            if not task_id and not approval_token:
                task_id = active_task(approval_db, device_id=device, operation=operation)
                if task_id is None:
                    return {"error":"No unique active owner-approved task"}
            elif not (task_id and approval_token and authorize(
                    approval_db, token=approval_token, device_id=device,
                    task_id=task_id, operation=operation)):
                return {"error":"Owner approval missing, expired or out of scope"}
    task={"operation":operation,"path":path,**kwargs}
    try:
        raw=json.dumps(task,ensure_ascii=False)
    except (TypeError,ValueError):
        return {"error":"Solicitacao invalida"}
    if len(raw.encode("utf-8"))>MAX_REQUEST_BYTES:
        return {"error":"Solicitacao maior que 100 KB"}
    if operation=="run_process":
        from device_registry import list_devices as inventory
        version=next((d.get("agent_version","") for d in inventory() if d["id"]==device),"")
        if not version.startswith(("0.4.","linux-0.4.")):
            return {"error":"Agente 0.4 requerido para controle remoto"}
    if operation=="search_files":
        from device_registry import list_devices as inventory
        version=next((d.get("agent_version","") for d in inventory() if d["id"]==device),"")
        if not version.startswith(("0.4.1","linux-0.4.1")):
            return {"error":"Agente 0.4.1 requerido para pesquisa"}
    job=str(uuid.uuid4())
    with db_open() as db:
        now=int(time.time())
        db.execute("DELETE FROM nexo_file_jobs WHERE created<?",(now-3600,))
        pending=db.execute(
            "SELECT COUNT(*) FROM nexo_file_jobs WHERE device_id=? AND state IN ('queued','claimed')",
            (device,)
        ).fetchone()[0]
        if pending>=4:
            return {"error":"Fila do dispositivo ocupada"}
        db.execute(
            "INSERT INTO nexo_file_jobs(job_id,device_id,task,state,created) VALUES(?,?,?,?,?)",
            (job,device,raw,"queued",now)
        )
    wait_seconds=(READONLY_WAIT_SECONDS if operation in READONLY_OPS
                  else WAIT_SECONDS)
    until=time.monotonic()+wait_seconds
    while time.monotonic()<until:
        with db_open() as db:
            record=db.execute("SELECT state,result FROM nexo_file_jobs WHERE job_id=?",(job,)).fetchone()
            if record and record[0]=="done":
                try:
                    result=json.loads(record[1] or "{}")
                except (TypeError,ValueError):
                    result={"error":"Resposta invalida"}
                if operation not in READONLY_OPS:
                    db.execute("DELETE FROM nexo_file_jobs WHERE job_id=?",(job,))
                return result
        time.sleep(0.4)
    with db_open() as db:
        if operation in READONLY_OPS:
            # A claimed read-only job may still finish after the HTTP wait.
            # Never pretend the command failed, nor discard its later receipt.
            db.execute("UPDATE nexo_file_jobs SET state='expired' "
                       "WHERE job_id=? AND state='queued'",(job,))
        else:
            db.execute("UPDATE nexo_file_jobs SET state='expired' "
                       "WHERE job_id=? AND state!='done'",(job,))
        row=db.execute("SELECT state,result FROM nexo_file_jobs WHERE job_id=?",
                       (job,)).fetchone()
        if row and row[0]=="done":
            result=json.loads(row[1] or "{}")
            if operation not in READONLY_OPS:
                db.execute("DELETE FROM nexo_file_jobs WHERE job_id=?",(job,))
            return result
    if operation in READONLY_OPS:
        if row and row[0]=="claimed":
            return {"state":"pending_confirmation","job_id":job,
                    "executed":None,"modified":None,
                    "note":"Agent claimed the operation; final outcome unknown"}
        return {"error":"Read-only job expired before agent claim",
                "job_id":job,"executed":False}
    return {"error":"Agente nao respondeu em 25 segundos"}


def claim(device_id,secret):
    with db_open() as db:
        db.execute("BEGIN IMMEDIATE")
        if not authenticate(db,device_id,secret):
            db.execute("ROLLBACK")
            return None
        now=int(time.time())
        db.execute(
            "UPDATE nexo_file_jobs SET state='expired' WHERE device_id=? AND state='queued' AND created<?",
            (device_id,now-40)
        )
        row=db.execute(
            "SELECT job_id,task FROM nexo_file_jobs WHERE device_id=? AND state='queued' ORDER BY created,job_id LIMIT 1",
            (device_id,)
        ).fetchone()
        if row is None:
            db.execute("COMMIT")
            return {}
        db.execute("UPDATE nexo_file_jobs SET state='claimed' WHERE job_id=?",(row[0],))
        # The audit entry commits with the claim, never afterwards.
        from command_audit import record_job_event
        record_job_event(db,row[0],"agent_claimed")
        db.execute("COMMIT")
        return {"job_id":row[0],**json.loads(row[1])}


def complete(device_id,secret,job_id,result):
    if not isinstance(result,dict):
        return False
    try:
        raw=json.dumps(result,ensure_ascii=False)
    except (TypeError,ValueError):
        return False
    if len(raw.encode("utf-8"))>MAX_RESULT_BYTES:
        return False
    with db_open() as db:
        db.execute("BEGIN IMMEDIATE")
        if not authenticate(db,device_id,secret):
            db.execute("ROLLBACK")
            return False
        cursor=db.execute(
            "UPDATE nexo_file_jobs SET state='done',result=?,completed=? "
            "WHERE job_id=? AND device_id=? AND state='claimed'",
            (raw,int(time.time()),job_id,device_id)
        )
        if cursor.rowcount!=1:
            db.execute("ROLLBACK")
            return False
        # Store a digest of output, not the output itself, in the audit trail.
        from command_audit import record_job_event
        record_job_event(db,job_id,"agent_completed",result=result)
        db.execute("COMMIT")
        return True