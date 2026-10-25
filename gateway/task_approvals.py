"""Task-scoped approvals for NEXO jobs.

Approval is issued only by a separate trusted owner-facing channel, never by
a model-supplied tool argument. Tokens are stored hashed and consumed at queue
time. Destructive actions require their own one-use approval.
"""
import hashlib
import secrets
import sqlite3
import time

READ_ONLY = frozenset({"list_dir", "read_text", "search_files"})
MUTATING = frozenset({"write_text", "patch_text", "run_process", "terminal_critical", "terminal_capacity", "docker_critical"})
DESTRUCTIVE = frozenset({"delete", "remove_volume", "drop_database", "firewall_change", "reboot"})

def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_approvals (
        token_hash TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        operations TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        destructive INTEGER NOT NULL DEFAULT 0,
        consumed INTEGER NOT NULL DEFAULT 0
    )""")

def issue(db, *, owner_verified, device_id, task_id, operations, ttl_seconds=900,
          destructive=False):
    if not owner_verified:
        raise PermissionError("Owner verification required")
    ops = frozenset(operations)
    if not device_id or not task_id or not ops or ttl_seconds < 1 or ttl_seconds > 3600:
        raise ValueError("Invalid approval scope")
    if destructive:
        if len(ops) != 1 or not ops <= DESTRUCTIVE:
            raise ValueError("Destructive approval must name exactly one operation")
    elif not ops <= MUTATING:
        raise ValueError("Invalid task operations")
    init(db)
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    db.execute("INSERT INTO nexo_approvals VALUES (?,?,?,?,?,0,?,0)",
               (digest, device_id, task_id, ",".join(sorted(ops)),
                int(time.time()) + ttl_seconds, int(destructive)))
    return token

def authorize(db, *, token, device_id, task_id, operation, destructive=False):
    if operation in READ_ONLY and not destructive:
        return True
    if not isinstance(token, str) or not token:
        return False
    init(db)
    digest = hashlib.sha256(token.encode()).hexdigest()
    row = db.execute("""SELECT device_id,task_id,operations,expires_at,revoked,
                               destructive,consumed FROM nexo_approvals
                        WHERE token_hash=?""", (digest,)).fetchone()
    if not row:
        return False
    device, task, ops, expiry, revoked, is_destructive, consumed = row
    if (device != device_id or task != task_id or operation not in ops.split(",")
        or expiry <= int(time.time()) or revoked or bool(is_destructive) != bool(destructive)
        or (destructive and consumed)):
        return False
    if destructive:
        changed = db.execute("""UPDATE nexo_approvals SET consumed=1
                    WHERE token_hash=? AND consumed=0 AND revoked=0""",
                    (digest,)).rowcount
        return changed == 1
    return True

def revoke(db, token):
    init(db)
    digest = hashlib.sha256(token.encode()).hexdigest()
    return db.execute("UPDATE nexo_approvals SET revoked=1 WHERE token_hash=?",
                      (digest,)).rowcount


def exact_task_approved(db, *, device_id, task_id, operation):
    """Check one exact owner-issued task without exposing its bearer token."""
    if operation not in MUTATING:
        return False
    init(db)
    rows=db.execute("""SELECT operations FROM nexo_approvals
                       WHERE device_id=? AND task_id=? AND revoked=0
                         AND consumed=0 AND destructive=0 AND expires_at>?""",
                    (device_id,task_id,int(time.time()))).fetchall()
    return any(operation in ops.split(",") for (ops,) in rows)


def active_task(db, *, device_id, operation):
    """Resolve one unique owner-issued active grant without exposing its token.

    This supports MCP clients with an older published schema. Multiple matching
    tasks are deliberately ambiguous and therefore denied.
    """
    if operation not in MUTATING:
        return None
    init(db)
    rows = db.execute("""SELECT task_id, operations FROM nexo_approvals
                         WHERE device_id=? AND revoked=0 AND consumed=0
                           AND destructive=0 AND expires_at>?""",
                      (device_id, int(time.time()))).fetchall()
    matching = [task for task, ops in rows if operation in ops.split(",")]
    return matching[0] if len(matching) == 1 else None


def revoke_task(db, *, device_id, task_id):
    """Revoke all grants for one named task on a specific machine."""
    if not device_id or not task_id:
        raise ValueError("Task and device required")
    init(db)
    return db.execute("""UPDATE nexo_approvals SET revoked=1
                         WHERE device_id=? AND task_id=? AND revoked=0""",
                      (device_id, task_id)).rowcount
