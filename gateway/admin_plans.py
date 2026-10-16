"""NEXO 0.7 privileged-operation catalog: preview ONLY, fail closed.

There is no privileged executor or authorization transition in this module.
Never turn these previews into executable jobs without a separate least-
privileged broker and independent owner confirmation for critical changes.
"""
from contextlib import closing
import os
import re
import time
import uuid

from command_audit import append as audit_append, digest
from device_registry import connection, list_devices

TASK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
PENDING_SECONDS = 1200
CATALOG = {
    ("git.status", "nexo-commander"): (
        "low", "Consulta read-only do estado Git local do NEXO.",
        "Sem alteração, conexão remota ou comando parametrizável."),
    ("docker.restart", "nexo-gateway"): (
        "high", "Pode interromper o painel e as chamadas MCP durante o reinício.",
        "Preservar banco/volumes e confirmar saúde após reiniciar."),
    ("docker.restart", "nexo-agent-hub"): (
        "high", "Interrompe temporariamente a comunicação privada com os agentes.",
        "Preservar a fila e confirmar conectividade após reiniciar."),
    ("systemd.restart", "nexo-linux-agent.service"): (
        "high", "Interrompe temporariamente as tarefas do agente na VPS.",
        "Validar a configuração do serviço e confirmar heartbeat após reiniciar."),
    ("git.fetch", "nexo-commander"): (
        "elevated", "Atualizaria referências Git locais, sem fazer merge ou deploy.",
        "Conferir branch, origem, alterações locais e credenciais antes de liberar."),
}


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_admin_plans (
        plan_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        target TEXT NOT NULL,
        description TEXT NOT NULL,
        risk TEXT NOT NULL,
        impact TEXT NOT NULL,
        validation TEXT NOT NULL,
        manifest_sha256 TEXT NOT NULL,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'preview_only'
    )""")


def request_plan(*, device_id, task_id, operation, target, description):
    if ((operation,target)==("git.status","nexo-commander")
            and os.environ.get("NEXO_READONLY_PLAN_SIGNING_ENABLED")!="yes"):
        return {"error":"Read-only plan issuance is disabled"}
    if (not isinstance(operation, str) or not isinstance(target, str)
            or (operation, target) not in CATALOG
            or not isinstance(task_id, str) or not TASK.fullmatch(task_id)
            or not isinstance(description, str)
            or not 1 <= len(description.strip()) <= 220):
        return {"error": "Operation, target or task description not permitted"}
    try:
        device_id = str(uuid.UUID(device_id))
    except (ValueError,TypeError):
        return {"error": "Invalid device"}
    matching=[item for item in list_devices() if item["id"] == device_id]
    if (len(matching) != 1 or matching[0]["status"] != "online"
            or str(matching[0]["platform"]).casefold() != "linux"
            or matching[0]["name"] != "bta"):
        return {"error": "An online Linux device is required"}
    risk, impact, validation = CATALOG[(operation,target)]
    manifest={"device_id":device_id, "task_id":task_id, "operation":operation,
              "target":target, "description":description.strip(),
              "risk":risk, "impact":impact, "validation":validation,
              "executable":False}
    manifest_sha=digest(manifest)
    now=int(time.time())
    plan_id=str(uuid.uuid4())
    with closing(connection()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        db.execute("""INSERT INTO nexo_admin_plans
            (plan_id,device_id,task_id,operation,target,description,risk,impact,
             validation,manifest_sha256,created,expires)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (plan_id,device_id,task_id,operation,target,description.strip(),
             risk,impact,validation,manifest_sha,now,now+PENDING_SECONDS))
        audit_append(db,event="admin_plan_prepared",device_id=device_id,
                     request_id=plan_id,task_id=task_id,
                     payload_sha256=manifest_sha)
        db.execute("COMMIT")
    from approval_portal import BASE
    return {"plan_id":plan_id, "status":"preview_only", "executable":False,
            "operation":operation,"target":target, "risk":risk,
            "impact":impact,"validation":validation,
            "manifest_sha256":manifest_sha,"owner_url":BASE+"/approve"}


def recent(db,limit=12):
    init(db)
    now=int(time.time())
    if type(limit) is not int or not 1<=limit<=20:
        raise ValueError("Invalid limit")
    return db.execute("""SELECT p.plan_id,p.task_id,p.operation,p.target,
                  p.description,p.risk,p.impact,p.validation,
                  p.manifest_sha256,p.created,p.expires,p.state,d.hostname
            FROM nexo_admin_plans p JOIN devices d ON d.device_id=p.device_id
            ORDER BY p.created DESC,p.plan_id DESC LIMIT ?""",(limit,)).fetchall()


def execute_plan(*_args, **_kwargs):
    """There is no executable broker in this preview-only milestone."""
    raise PermissionError("Critical operations disabled: independent owner confirmation and broker required")
