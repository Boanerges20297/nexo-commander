"""Constrained Docker operations through the enrolled resident Linux root agent.

No terminal, arbitrary argv, volume deletion or compose execution is exposed.
All mutations require an exact, single-use owner approval via the portal.
"""
from contextlib import closing
import hashlib
import json
import re
import time
import uuid

from device_registry import connection
from terminal_jobs import AGENT_STALE_SECONDS, init as terminal_init
from root_sessions import ROOT_DEVICE, enabled_device

IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\Z")
QUERIES = frozenset(("containers", "container", "network", "logs", "sti-vpn"))
OPERATIONS = frozenset(("container.start", "container.restart", "network.connect", "sti-vpn.reconcile"))
WAIT_SECONDS = 11


def _checked(kind, target, network=""):
    if kind not in QUERIES | OPERATIONS:
        raise ValueError("Unsupported Docker operation")
    if not isinstance(target, str) or not isinstance(network, str):
        raise ValueError("Invalid target")
    if kind in ("containers", "sti-vpn", "sti-vpn.reconcile"):
        if target or network:
            raise ValueError("Fixed-scope inspection/reconciliation accepts no target")
    elif not IDENT.fullmatch(target):
        raise ValueError("Invalid Docker object name")
    if kind == "network.connect":
        if not IDENT.fullmatch(network):
            raise ValueError("Invalid network name")
    elif network:
        raise ValueError("Unexpected network")
    return {"kind": kind, "target": target, "network": network}


def _root_agent():
    if not ROOT_DEVICE or not enabled_device(ROOT_DEVICE):
        raise ValueError("Enrolled root agent not configured")
    now = int(time.time())
    with closing(connection()) as db:
        terminal_init(db)
        row = db.execute("""SELECT instance_id,launcher_user,platform,last_seen
            FROM nexo_remote_agents WHERE device_id=?""", (ROOT_DEVICE,)).fetchone()
    if (not row or row[1] != "root" or row[2].casefold() != "linux"
            or now - row[3] > AGENT_STALE_SECONDS):
        raise ValueError("Resident root agent offline")
    return ROOT_DEVICE, row[0]


def _task_id(device, instance, payload):
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256((device + "|" + instance + "|" + canonical).encode()).hexdigest()
    return "docker-" + digest[:32]


def _queue(device, instance, payload, approved_task=""):
    from terminal_jobs import init as jobs_init
    from terminal_audit import append as audit_append
    from task_approvals import exact_task_approved, revoke_task
    jid = str(uuid.uuid4())
    now = int(time.time())
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    with closing(connection()) as db:
        jobs_init(db)
        db.execute("BEGIN IMMEDIATE")
        # Check again in the same transaction as the insertion.
        row = db.execute("""SELECT instance_id,launcher_user,last_seen
            FROM nexo_remote_agents WHERE device_id=?""", (device,)).fetchone()
        if (not row or row[0] != instance or row[1] != "root"
                or row[2] < now - AGENT_STALE_SECONDS):
            db.execute("ROLLBACK")
            return {"error": "Agent changed or went offline"}
        if approved_task:
            from root_sessions import valid as valid_root
            if not valid_root(db, device, instance):
                db.execute("ROLLBACK")
                return {"error": "Root passkey lease expired"}
        if approved_task and not exact_task_approved(
                db, device_id=device, task_id=approved_task,
                operation="docker_critical"):
            db.execute("ROLLBACK")
            return {"error": "Owner approval expired"}
        count = db.execute("""SELECT count(*) FROM nexo_terminal_jobs
            WHERE device_id=? AND instance_id=? AND state IN ('queued','claimed')""",
            (device, instance)).fetchone()[0]
        if count >= 8:
            db.execute("ROLLBACK")
            return {"error": "Root diagnostic queue busy"}
        action = "docker_mutate" if approved_task else "docker_query"
        db.execute("""INSERT INTO nexo_terminal_jobs
            (job_id,device_id,instance_id,action,payload,state,created)
            VALUES (?,?,?,?,?,'queued',?)""",
            (jid, device, instance, action, encoded, now))
        audit_append(db, event="approval_consumed" if approved_task else "queued",
                     device_id=device, instance_id=instance, session_id="docker",
                     risk="critical" if approved_task else "normal",
                     command_sha256=digest, command_redacted=encoded)
        if approved_task:
            revoke_task(db, device_id=device, task_id=approved_task)
        db.execute("COMMIT")
    until = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < until:
        with closing(connection()) as db:
            row = db.execute("SELECT state,result FROM nexo_terminal_jobs WHERE job_id=?",
                             (jid,)).fetchone()
            if row and row[0] == "done":
                db.execute("DELETE FROM nexo_terminal_jobs WHERE job_id=?", (jid,))
                try:
                    result = json.loads(row[1] or "{}")
                except (TypeError, ValueError):
                    result = {"error": "Invalid agent response"}
                return result
        time.sleep(0.15)
    with closing(connection()) as db:
        db.execute("""UPDATE nexo_terminal_jobs SET state='expired'
            WHERE job_id=? AND state IN ('queued','claimed')""", (jid,))
    return {"error": "Docker agent timeout", "job_id": jid}


def query(kind="containers", target=""):
    try:
        payload = _checked(kind, target)
        device, instance = _root_agent()
    except ValueError as exc:
        return {"error": str(exc)}
    return _queue(device, instance, payload)


def operation(kind, target, network=""):
    try:
        payload = _checked(kind, target, network)
        if kind not in OPERATIONS:
            raise ValueError("Operation is read-only; use query")
        device, instance = _root_agent()
    except ValueError as exc:
        return {"error": str(exc)}
    # Never use a privileged interactive shell to request WebAuthn.
    # Critical Docker actions require BOTH a current root passkey lease and
    # a separately approved exact, one-use task.
    from root_sessions import require as require_passkey
    gate = require_passkey(device, instance)
    if gate:
        return gate
    task = _task_id(device, instance, payload)
    from task_approvals import exact_task_approved
    with closing(connection()) as db:
        approved = exact_task_approved(
            db, device_id=device, task_id=task,
            operation="docker_critical")
    if not approved:
        from approval_portal import queue_request
        preview = (kind + " " + target + ((" on " + network) if network else "")).strip()
        decision = queue_request(
            device_id=device, task_id=task,
            description="Aprovar UMA operação Docker na VPS: " + preview,
            operations=["docker_critical"], valid_minutes=5)
        if "error" in decision:
            return decision
        return {"status": "approval_required", "request_id": decision["request_id"],
                "owner_url": decision["owner_url"], "operation": preview,
                "note": "No operation executed; approve then call again."}
    return _queue(device, instance, payload, task)


def root_authorization_status():
    """Read-only owner root lease state, never creates a new request."""
    if not ROOT_DEVICE:
        return {"state": "not_configured"}
    try:
        device, instance = _root_agent()
    except ValueError:
        return {"state": "agent_offline"}
    from root_sessions import init as root_init
    now = int(time.time())
    with closing(connection()) as db:
        root_init(db)
        lease = db.execute("""SELECT expires,revoked FROM nexo_root_leases
            WHERE device_id=? AND instance_id=?""", (device, instance)).fetchone()
        if lease and not lease[1] and lease[0] > now:
            return {"state": "authorized", "seconds_remaining": lease[0]-now}
        pending = db.execute("""SELECT expires FROM nexo_root_requests
            WHERE device_id=? AND instance_id=? AND state='pending'
              AND expires>? ORDER BY created DESC LIMIT 1""",
            (device, instance, now)).fetchone()
        if pending:
            return {"state": "awaiting_passkey", "seconds_remaining": pending[0]-now}
        if lease:
            return {"state": "revoked" if lease[1] else "expired"}
    return {"state": "passkey_required"}
