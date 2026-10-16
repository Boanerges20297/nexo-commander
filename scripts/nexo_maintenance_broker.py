"""NEXO privileged maintenance protocol, preview ONLY.

No privileged executor, root shell, restart, or Git mutation is reachable here.
The independent owner WebAuthn verifier is present; execution is disabled.
"""
import hashlib, json, os, pwd, secrets, signal, socket, sqlite3, stat, struct, time, uuid
from contextlib import closing
from pathlib import Path

from nexo_owner_proof import (PINNED_KEY, challenge_for, encode64,
                              decode64, verify_assertion)
import nexo_readonly_exec as readonly_exec
import nexo_plan_origin as plan_origin

SOCKET=Path("/run/nexo-maintenance/maintenance.sock")
DB=Path("/var/lib/nexo-maintenance/challenges.sqlite3")
CLIENT="nexo-agent"
LIFETIME=90
CAPACITY=20
GATEWAY_ORIGIN_PUBLIC_KEY=Path("/etc/nexo/gateway-plan-origin.pub")
CATALOG=frozenset({
    ("docker.restart","nexo-gateway"),
    ("docker.restart","nexo-agent-hub"),
    ("systemd.restart","nexo-linux-agent.service"),
    ("git.fetch","nexo-commander"),
})

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),
                      ensure_ascii=True,allow_nan=False).encode("ascii")

def _uuid(value):
    try:
        return isinstance(value,str) and str(uuid.UUID(value))==value
    except (ValueError,TypeError):
        return False

def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_maintenance_challenge (
        id TEXT PRIMARY KEY, plan_id TEXT UNIQUE NOT NULL,
        device_id TEXT NOT NULL, operation TEXT NOT NULL, target TEXT NOT NULL,
        nonce_hash TEXT NOT NULL, manifest_hash TEXT NOT NULL,
        created INTEGER NOT NULL, expires INTEGER NOT NULL,
        assertion_challenge TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN
          ('preview_only','proof_pending','signature_verified_preview_only',
           'denied','cancelled'))
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_maintenance_owner_counter (
        id INTEGER PRIMARY KEY CHECK(id=1),
        credential_sha256 TEXT NOT NULL,
        sign_count INTEGER NOT NULL
    )""")

def prepare(db,*,plan_id,device_id,operation,target,now=None):
    if (not _uuid(plan_id) or not _uuid(device_id)
            or not isinstance(operation,str) or not isinstance(target,str)
            or (operation,target) not in CATALOG):
        return {"error":"Invalid plan, device, or operation/target"}
    now=int(time.time()) if now is None else now
    if type(now) is not int or now<0:
        return {"error":"Invalid clock"}
    init(db)
    db.execute("BEGIN IMMEDIATE")
    if db.execute("SELECT 1 FROM nexo_maintenance_challenge WHERE plan_id=?",
                  (plan_id,)).fetchone():
        db.execute("ROLLBACK")
        return {"error":"Plan already challenged"}
    if db.execute("""SELECT count(*) FROM nexo_maintenance_challenge
        WHERE state='preview_only' AND expires>?""",(now,)).fetchone()[0]>=CAPACITY:
        db.execute("ROLLBACK")
        return {"error":"Challenge queue full"}
    nonce=secrets.token_urlsafe(32)
    expires=now+LIFETIME
    manifest={"purpose":"NEXO privileged maintenance preview v1",
              "plan_id":plan_id,"device_id":device_id,
              "operation":operation,"target":target,
              "nonce":nonce,"expires":expires}
    digest=hashlib.sha256(canonical(manifest)).hexdigest()
    ident=str(uuid.uuid4())
    challenge = challenge_for(
        challenge_id=ident, plan_id=plan_id, device_id=device_id,
        operation=operation, target=target, manifest_sha256=digest,
        nonce=nonce, expires=expires)
    db.execute("""INSERT INTO nexo_maintenance_challenge
        VALUES(?,?,?,?,?,?,?,?,?,?,'preview_only')""",
        (ident,plan_id,device_id,operation,target,
         hashlib.sha256(nonce.encode()).hexdigest(),digest,now,expires,
         encode64(challenge)))
    db.execute("COMMIT")
    return {"challenge_id":ident,"manifest_sha256":digest,
            "operation":operation,"target":target,"device_id":device_id,
            "plan_id":plan_id,"webauthn_challenge":encode64(challenge),
            "expires":expires,"state":"preview_only","executable":False}

def inspect(db,challenge_id,now=None):
    if not _uuid(challenge_id):
        return {"error":"Invalid challenge"}
    now=int(time.time()) if now is None else now
    init(db)
    row=db.execute("""SELECT plan_id,device_id,operation,target,
        manifest_hash,expires,state FROM nexo_maintenance_challenge
        WHERE id=?""",(challenge_id,)).fetchone()
    if row is None:
        return {"error":"Unknown challenge"}
    plan,device,operation,target,manifest,expires,state=row
    return {"plan_id":plan,"device_id":device,"operation":operation,
            "target":target,"manifest_sha256":manifest,"expires":expires,
            "state":"expired" if expires<=now else state,"executable":False}

def cancel(db,challenge_id):
    if not _uuid(challenge_id):
        return {"error":"Invalid challenge"}
    init(db)
    db.execute("BEGIN IMMEDIATE")
    changed=db.execute("""UPDATE nexo_maintenance_challenge SET state='cancelled'
        WHERE id=? AND state='preview_only'""",(challenge_id,)).rowcount
    db.execute("COMMIT")
    return {"cancelled":bool(changed),"executable":False}


def prove_owner_signature(db, challenge_id, response, *, now=None,
                          trusted_path=PINNED_KEY, expected_uid=0):
    """Root broker verifies its own challenge with its own pinned COSE key.

    Consume challenge BEFORE crypto verification (failed attempts cannot
    be retried), and re-check the independent counter under a transaction.
    No execution, approval token, privileged job or grant is emitted.
    """
    if not _uuid(challenge_id) or not isinstance(response,dict):
        return {"error":"Invalid owner signature request"}
    now=int(time.time()) if now is None else now
    if type(now) is not int or now<0:
        return {"error":"Invalid time"}
    try:
        if len(canonical(response))>12000:
            return {"error":"Owner assertion too large"}
    except (TypeError, ValueError, OverflowError):
        return {"error":"Invalid owner assertion"}
    init(db)
    db.execute("BEGIN IMMEDIATE")
    row=db.execute("""SELECT assertion_challenge,expires,state
        FROM nexo_maintenance_challenge WHERE id=?""",
        (challenge_id,)).fetchone()
    if row is None or row[1]<=now or row[2]!="preview_only":
        db.execute("ROLLBACK")
        return {"error":"Challenge missing, expired or already used"}
    db.execute("""UPDATE nexo_maintenance_challenge SET state='proof_pending'
                  WHERE id=? AND state='preview_only'""",(challenge_id,))
    pinned=db.execute("""SELECT credential_sha256,sign_count
          FROM nexo_maintenance_owner_counter WHERE id=1""").fetchone()
    db.execute("COMMIT")

    fingerprint=pinned[0] if pinned else None
    previous_count=pinned[1] if pinned else 0
    try:
        verified=verify_assertion(response=response,
            challenge=decode64(row[0],maximum=100),
            trusted_path=trusted_path,expected_uid=expected_uid,
            sign_count=previous_count)
        if fingerprint is not None and verified["credential_sha256"]!=fingerprint:
            raise PermissionError("Unexpected passkey rotation")
    except Exception:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""UPDATE nexo_maintenance_challenge SET state='denied'
            WHERE id=? AND state='proof_pending'""",(challenge_id,))
        db.execute("COMMIT")
        return {"error":"Independent broker WebAuthn verification refused",
                "executable":False}

    db.execute("BEGIN IMMEDIATE")
    # Refuse a concurrently updated sign counter, even if another
    # challenge was signed correctly using the same authenticator.
    current=db.execute("""SELECT credential_sha256,sign_count
        FROM nexo_maintenance_owner_counter WHERE id=1""").fetchone()
    state=db.execute("""SELECT state,expires
        FROM nexo_maintenance_challenge WHERE id=?""",
        (challenge_id,)).fetchone()
    unchanged=(current==pinned)
    if not unchanged or state!=("proof_pending",row[1]) or row[1]<=int(time.time()):
        db.execute("""UPDATE nexo_maintenance_challenge SET state='denied'
            WHERE id=? AND state='proof_pending'""",(challenge_id,))
        db.execute("COMMIT")
        return {"error":"Broker challenge changed or expired during verification",
                "executable":False}
    if current is None:
        db.execute("""INSERT INTO nexo_maintenance_owner_counter
            (id,credential_sha256,sign_count) VALUES (1,?,?)""",
            (verified["credential_sha256"],verified["sign_count"]))
    else:
        db.execute("""UPDATE nexo_maintenance_owner_counter SET sign_count=?
                       WHERE id=1""",(verified["sign_count"],))
    db.execute("""UPDATE nexo_maintenance_challenge
        SET state='signature_verified_preview_only'
        WHERE id=? AND state='proof_pending'""",(challenge_id,))
    db.execute("COMMIT")
    return {"signature_valid":True,
            "state":"signature_verified_preview_only",
            "challenge_id":challenge_id,"executable":False}


def execute(*args,**kwargs):
    raise PermissionError("No owner step-up verifier or privileged executor deployed")

def peer_uid(conn):
    _,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,
                 socket.SO_PEERCRED,struct.calcsize("3i")))
    return uid

def handle(conn,expected_uid,db):
    try:
        if peer_uid(conn)!=expected_uid:
            return {"error":"Unauthorized local peer"}
        conn.settimeout(3)
        data=bytearray()
        while True:
            chunk=conn.recv(512)
            if not chunk:
                break
            data.extend(chunk)
            if len(data)>14000:
                return {"error":"Oversized request"}
        request=json.loads(data.decode("utf-8"))
        if not isinstance(request,dict) or not isinstance(request.get("action"),str):
            return {"error":"Invalid request"}
        if request["action"]=="prepare" and set(request)=={
                "action","plan_id","device_id","operation","target"}:
            return prepare(db,plan_id=request["plan_id"],
                 device_id=request["device_id"],operation=request["operation"],
                 target=request["target"])
        if request["action"]=="inspect" and set(request)=={"action","challenge_id"}:
            return inspect(db,request["challenge_id"])
        if request["action"]=="cancel" and set(request)=={"action","challenge_id"}:
            return cancel(db,request["challenge_id"])
        if request["action"]=="prove" and set(request)=={
                "action","challenge_id","response"}:
            return prove_owner_signature(db,request["challenge_id"],
                                         request["response"])
        # Standalone origin VERIFY only; this is not an execution or grant
        # endpoint. A valid signature cannot authorize any maintenance.
        if request["action"]=="verify_plan_origin" and set(request)=={
                "action","envelope"}:
            try:
                verified=plan_origin.verify_origin(
                    request["envelope"],trusted_key=GATEWAY_ORIGIN_PUBLIC_KEY)
                return verified if verified.get("executable") is False else {
                    "error":"Unexpected execution authority","executable":False}
            except Exception:
                return {"error":"Gateway plan origin could not be verified",
                        "origin_verified":False,"executable":False}
        # Fail closed even if an operator sets the experimental flag:
        # the independent Gateway-signed plan check is not yet wired here.
        # No execution RPC is reachable through this production-facing socket.
        if request["action"] in ("readonly_prepare","readonly_complete"):
            if os.environ.get("NEXO_READONLY_EXEC_ENABLED")!="yes":
                return {"error":"Read-only execution is disabled",
                        "executed":False}
            if request["action"]=="readonly_prepare" and set(request)=={
                    "action","envelope"}:
                envelope=request["envelope"]
                if not isinstance(envelope,dict):
                    return {"error":"Invalid signed plan","executed":False}
                claims=envelope.get("claims")
                if not isinstance(claims,dict):
                    return {"error":"Invalid signed claims","executed":False}
                return readonly_exec.prepare(
                    db,plan_id=claims.get("plan_id"),
                    device_id=claims.get("device_id"),
                    operation=claims.get("operation"),
                    target=claims.get("target"),
                    origin_envelope=envelope,
                    trusted_plan_key=GATEWAY_ORIGIN_PUBLIC_KEY)
            if request["action"]=="readonly_complete" and set(request)=={
                    "action","challenge_id","response","envelope"}:
                return readonly_exec.complete(
                    db,request["challenge_id"],request["response"],
                    origin_envelope=request["envelope"],
                    trusted_plan_key=GATEWAY_ORIGIN_PUBLIC_KEY)
            return {"error":"Invalid read-only protocol message","executed":False}
        return {"error":"No authorization or execution method exists"}
    except (OSError,ValueError,UnicodeError,sqlite3.Error,socket.timeout) as exc:
        return {"error":"Maintenance broker refused: "+type(exc).__name__}

def main():
    if os.geteuid()!=0:
        raise RuntimeError("Isolated broker requires root")
    configured_uid=os.environ.get("NEXO_AGENT_UID")
    configured_gid=os.environ.get("NEXO_AGENT_GID")
    if configured_uid is not None or configured_gid is not None:
        if (not configured_uid or not configured_gid
                or not configured_uid.isdecimal() or not configured_gid.isdecimal()
                or not 1<=int(configured_uid)<=65534
                or not 1<=int(configured_gid)<=65534):
            raise RuntimeError("Invalid independent agent UID/GID")
        uid,gid=int(configured_uid),int(configured_gid)
    else:
        uid=pwd.getpwnam(CLIENT).pw_uid
        gid=pwd.getpwnam(CLIENT).pw_gid
    for path in (SOCKET.parent,DB.parent):
        if path.is_symlink() or not path.is_dir():
            raise RuntimeError("Protected runtime directory unavailable")
        info=path.stat()
        if info.st_uid!=0 or info.st_mode&0o022:
            raise RuntimeError("Unsafe runtime directory")
    if DB.is_symlink():
        raise RuntimeError("Unsafe broker state database symlink")
    # /run is volatile but a hard-killed container can leave a stale socket
    # in the protected bind mount. Refuse unfamiliar objects/live listeners.
    if SOCKET.exists() or SOCKET.is_symlink():
        if SOCKET.is_symlink():
            raise RuntimeError("Unsafe broker socket symlink")
        current=SOCKET.stat()
        if (not stat.S_ISSOCK(current.st_mode) or current.st_uid!=0
                or current.st_gid!=gid or stat.S_IMODE(current.st_mode)!=0o660):
            raise RuntimeError("Unsafe occupied broker socket")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as probe:
            probe.settimeout(0.4)
            try:
                probe.connect(str(SOCKET))
            except ConnectionRefusedError:
                SOCKET.unlink()
            else:
                raise RuntimeError("Broker socket already has a live listener")
    def stop(_signum,_frame):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM,stop)
    with closing(sqlite3.connect(str(DB),isolation_level=None)) as db:
        os.chmod(DB,0o600)
        init(db)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            listener.bind(str(SOCKET))
            # systemd launches User=root, Group=nexo-agent. The socket
            # inherits precisely this owner/group. Refuse an unexpected
            # identity instead of requiring CAP_CHOWN to fix it.
            bound=SOCKET.stat()
            if bound.st_uid!=0 or bound.st_gid!=gid:
                raise PermissionError("Wrong protected broker socket identity")
            os.chmod(SOCKET,0o660)
            listener.listen(4)
            try:
                while True:
                    conn,_=listener.accept()
                    with conn:
                        reply=canonical(handle(conn,uid,db))
                        try:
                            conn.sendall(reply[:10000])
                        except (BrokenPipeError, ConnectionResetError, OSError):
                            # An invalid/aborted local client must never take
                            # down the independent proof-only broker.
                            pass
            finally:
                SOCKET.unlink(missing_ok=True)

if __name__=="__main__":
    main()
