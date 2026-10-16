"""Private VPN-only control-plane for NEXO agents.

It carries enrollment, heartbeat, scoped legacy jobs and the opt-in NEXO Remote
terminal transport. Remote terminal routes are available only when
NEXO_REMOTE_TERMINAL_ENABLED=yes and remain private to the agent network.
MUST NOT be published through Traefik or bound on the public host.
"""
from contextlib import closing
import hmac
import os
import re
import uuid
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from device_registry import enroll_once, heartbeat, connection, token_hash
from file_jobs import claim, complete
from file_jobs import claim as claim_files, complete as complete_files
import terminal_jobs
import terminal_audit

OWNER_VPN_GATEWAY = os.environ.get("NEXO_WG_PROXY_SOURCE", "172.16.4.2")
ALLOW_FIRST_ENROLL = os.environ.get("NEXO_ALLOW_FIRST_ENROLL", "") == "yes"

def _inside_vpn(request: Request) -> bool:
    return bool(request.client and request.client.host == OWNER_VPN_GATEWAY)

async def health(request: Request):
    if not _inside_vpn(request) and request.client.host != "127.0.0.1":
        return JSONResponse({"error":"private network only"}, status_code=403)
    return JSONResponse({"status":"ok","service":"nexo-agent-hub","version":"0.8.0"})

async def enroll(request: Request):
    if not _inside_vpn(request) or not ALLOW_FIRST_ENROLL:
        return JSONResponse({"error":"enrollment disabled"}, status_code=403)
    try:
        body = await request.json()
        device_id = str(uuid.UUID(str(body["device_id"])))
        hostname = str(body["hostname"]).strip()[:80]
        platform = str(body.get("platform","windows")).strip()[:80]
        secret = str(body["secret"])
    except (KeyError, TypeError, ValueError, AttributeError):
        return JSONResponse({"error":"invalid enrollment payload"}, status_code=400)
    if not hostname or not platform or not re.fullmatch(r"[0-9a-f]{64}",secret):
        return JSONResponse({"error":"invalid enrollment fields"}, status_code=400)
    if not enroll_once(device_id,hostname,platform,secret):
        return JSONResponse({"error":"initial enrollment already consumed"}, status_code=409)
    return JSONResponse({"enrolled":True,"device_id":device_id}, status_code=201)

async def pulse(request: Request):
    # VPS host bridge may report presence only; other endpoints remain VPN-only.
    if not (_inside_vpn(request) or (request.client and request.client.host == "172.16.4.1")):
        return JSONResponse({"error":"private network only"}, status_code=403)
    authorization=request.headers.get("authorization","")
    if not authorization.startswith("Bearer "):
        return JSONResponse({"error":"authentication required"},status_code=401)
    try:
        body=await request.json()
        device_id=str(uuid.UUID(str(body["device_id"])))
        version=str(body.get("version","0.1.0"))
        secret=authorization[7:]
    except (KeyError, ValueError, TypeError, AttributeError):
        return JSONResponse({"error":"invalid heartbeat payload"},status_code=400)
    if not re.fullmatch(r"[0-9a-f]{64}", secret) or not heartbeat(device_id,secret,version):
        return JSONResponse({"error":"unauthorized device"},status_code=401)
    return JSONResponse({"ok":True,"next_heartbeat_seconds":60})

async def next_readonly_job(request: Request):
    if not _inside_vpn(request):
        return JSONResponse({"error":"private network only"},status_code=403)
    device_id=request.query_params.get("device_id","")
    auth=request.headers.get("authorization","")
    if not auth.startswith("Bearer ") or not re.fullmatch(r"[0-9a-f]{64}",auth[7:]):
        return JSONResponse({"error":"authentication required"},status_code=401)
    try:
        device_id=str(uuid.UUID(device_id))
    except (ValueError,TypeError):
        return JSONResponse({"error":"invalid device id"},status_code=400)
    result=claim(device_id,auth[7:])
    if result is None:
        return JSONResponse({"error":"unauthorized device"},status_code=401)
    return JSONResponse({"job":result or None})

async def complete_readonly_job(request: Request):
    if not _inside_vpn(request):
        return JSONResponse({"error":"private network only"},status_code=403)
    auth=request.headers.get("authorization","")
    if not auth.startswith("Bearer ") or not re.fullmatch(r"[0-9a-f]{64}",auth[7:]):
        return JSONResponse({"error":"authentication required"},status_code=401)
    data=await request.body()
    if len(data)>27000:
        return JSONResponse({"error":"result too large"},status_code=413)
    try:
        import json
        body=json.loads(data)
        device_id=str(uuid.UUID(str(body["device_id"])))
        job_id=str(uuid.UUID(str(body["job_id"])))
        output=body["result"]
    except (KeyError,ValueError,TypeError,AttributeError):
        return JSONResponse({"error":"invalid completion"},status_code=400)
    if not complete(device_id,auth[7:],job_id,output):
        return JSONResponse({"error":"unauthorized or expired job"},status_code=404)
    return JSONResponse({"accepted":True})


async def next_file_job(request: Request):
    if not (_inside_vpn(request) or (request.client and request.client.host == "172.16.4.1")):
        return JSONResponse({"error":"private network only"},status_code=403)
    auth=request.headers.get("authorization","")
    device_id=request.query_params.get("device_id","")
    if not auth.startswith("Bearer ") or not re.fullmatch(r"[0-9a-f]{64}",auth[7:]):
        return JSONResponse({"error":"authentication required"},status_code=401)
    try: device_id=str(uuid.UUID(device_id))
    except (ValueError,TypeError): return JSONResponse({"error":"invalid device"},status_code=400)
    job=claim_files(device_id,auth[7:])
    if job is None: return JSONResponse({"error":"unauthorized"},status_code=401)
    return JSONResponse({"job":job or None})

async def complete_file_job(request: Request):
    if not (_inside_vpn(request) or (request.client and request.client.host == "172.16.4.1")):
        return JSONResponse({"error":"private network only"},status_code=403)
    auth=request.headers.get("authorization","")
    if not auth.startswith("Bearer ") or not re.fullmatch(r"[0-9a-f]{64}",auth[7:]):
        return JSONResponse({"error":"authentication required"},status_code=401)
    data=await request.body()
    if len(data)>27000: return JSONResponse({"error":"result too large"},status_code=413)
    try:
        import json
        body=json.loads(data)
        device_id=str(uuid.UUID(str(body["device_id"])))
        job_id=str(uuid.UUID(str(body["job_id"])))
    except (ValueError,TypeError,KeyError):return JSONResponse({"error":"invalid payload"},status_code=400)
    if not complete_files(device_id,auth[7:],job_id,body.get("result")):
        return JSONResponse({"error":"not accepted"},status_code=404)
    return JSONResponse({"accepted":True})

async def remote_heartbeat(request: Request):
    if not (_inside_vpn(request) or (request.client and request.client.host == "172.16.4.1")):
        return JSONResponse({"error":"private network only"},status_code=403)
    auth=request.headers.get("authorization","")
    if not auth.startswith("Bearer ") or not re.fullmatch(r"[0-9a-f]{64}",auth[7:]):
        return JSONResponse({"error":"authentication required"},status_code=401)
    data=await request.body()
    if len(data)>4000:
        return JSONResponse({"error":"payload too large"},status_code=413)
    try:
        import json
        body=json.loads(data)
        device_id=str(uuid.UUID(str(body["device_id"])))
        instance_id=str(uuid.UUID(str(body["instance_id"])))
        launcher_user=str(body["launcher_user"])
        platform=str(body["platform"])
        shell=str(body["shell"])
        pid=body["pid"]
    except (KeyError,ValueError,TypeError,AttributeError):
        return JSONResponse({"error":"invalid remote heartbeat"},status_code=400)
    ok=terminal_jobs.heartbeat(
        device_id,auth[7:],instance_id=instance_id,
        launcher_user=launcher_user,platform=platform,shell=shell,pid=pid)
    if not ok:
        return JSONResponse({"error":"remote terminal disabled or unauthorized"},
                            status_code=403)
    return JSONResponse({"ok":True})


async def next_remote_job(request: Request):
    if not (_inside_vpn(request) or (request.client and request.client.host == "172.16.4.1")):
        return JSONResponse({"error":"private network only"},status_code=403)
    auth=request.headers.get("authorization","")
    if not auth.startswith("Bearer ") or not re.fullmatch(r"[0-9a-f]{64}",auth[7:]):
        return JSONResponse({"error":"authentication required"},status_code=401)
    try:
        device_id=str(uuid.UUID(request.query_params.get("device_id","")))
        instance_id=str(uuid.UUID(request.query_params.get("instance_id","")))
    except (ValueError,TypeError,AttributeError):
        return JSONResponse({"error":"invalid remote identity"},status_code=400)
    job=terminal_jobs.claim(device_id,auth[7:],instance_id)
    if job is None:
        return JSONResponse({"error":"unauthorized or stale remote agent"},
                            status_code=401)
    import root_sessions
    expired=False
    with closing(connection()) as db:
        registered=db.execute("""SELECT launcher_user
            FROM nexo_remote_agents WHERE device_id=? AND instance_id=?""",
            (device_id,instance_id)).fetchone()
        if registered and registered[0]=="root":
            expired=(not root_sessions.enabled_device(device_id)
                    or not root_sessions.valid(db,device_id,instance_id))
        elif root_sessions.enabled_device(device_id):
            expired=not root_sessions.valid(db,device_id,instance_id)
    if expired and job and job.get("action") != "docker_query":
        # A revoked root lease MUST block terminal operations and Docker
        # mutations even if previously claimed. The narrowly scoped
        # docker_query broker is intentionally allowed without a shell lease.
        # Its fixed read-only argv is revalidated by the root agent.
        terminal_jobs.complete(device_id,auth[7:],instance_id,job["job_id"],
                               {"error":"Root revogado antes da entrega"})
        job={}
    return JSONResponse({"job":job or None,"revoke_all":expired})


async def complete_remote_job(request: Request):
    if not (_inside_vpn(request) or (request.client and request.client.host == "172.16.4.1")):
        return JSONResponse({"error":"private network only"},status_code=403)
    auth=request.headers.get("authorization","")
    if not auth.startswith("Bearer ") or not re.fullmatch(r"[0-9a-f]{64}",auth[7:]):
        return JSONResponse({"error":"authentication required"},status_code=401)
    data=await request.body()
    if len(data)>70000:
        return JSONResponse({"error":"result too large"},status_code=413)
    try:
        import json
        body=json.loads(data)
        device_id=str(uuid.UUID(str(body["device_id"])))
        instance_id=str(uuid.UUID(str(body["instance_id"])))
        job_id=str(uuid.UUID(str(body["job_id"])))
        result=body["result"]
    except (KeyError,ValueError,TypeError,AttributeError):
        return JSONResponse({"error":"invalid remote completion"},status_code=400)
    if not terminal_jobs.complete(
            device_id,auth[7:],instance_id,job_id,result):
        return JSONResponse({"error":"remote result rejected"},status_code=404)
    return JSONResponse({"accepted":True})


async def remote_audit(request: Request):
    if not (_inside_vpn(request) or (request.client and request.client.host == "172.16.4.1")):
        return JSONResponse({"error":"private network only"},status_code=403)
    auth=request.headers.get("authorization","")
    if not auth.startswith("Bearer ") or not re.fullmatch(r"[0-9a-f]{64}",auth[7:]):
        return JSONResponse({"error":"authentication required"},status_code=401)
    try:
        device_id=str(uuid.UUID(request.query_params.get("device_id","")))
        limit=int(request.query_params.get("limit","30"))
    except (ValueError,TypeError,AttributeError):
        return JSONResponse({"error":"invalid audit query"},status_code=400)
    if not 1<=limit<=100:
        return JSONResponse({"error":"invalid audit limit"},status_code=400)
    with closing(connection()) as db:
        row=db.execute(
            "SELECT secret_hash,revoked FROM devices WHERE device_id=?",
            (device_id,)
        ).fetchone()
        if not row or row[1] or not hmac.compare_digest(
                row[0],token_hash(auth[7:])):
            return JSONResponse({"error":"unauthorized device"},status_code=401)
        return JSONResponse({
            "integrity":terminal_audit.verify(db),
            "events":terminal_audit.recent_for_device(db,device_id,limit),
        })


app=Starlette(routes=[
    Route("/v1/health",health,methods=["GET"]),
    Route("/v1/files/next",next_file_job,methods=["GET"]),
    Route("/v1/files/result",complete_file_job,methods=["POST"]),
    Route("/v1/enroll",enroll,methods=["POST"]),
    Route("/v1/heartbeat",pulse,methods=["POST"]),
    Route("/v1/jobs/next",next_readonly_job,methods=["GET"]),
    Route("/v1/jobs/result",complete_readonly_job,methods=["POST"]),
    Route("/v1/remote/heartbeat",remote_heartbeat,methods=["POST"]),
    Route("/v1/remote/next",next_remote_job,methods=["GET"]),
    Route("/v1/remote/result",complete_remote_job,methods=["POST"]),
    Route("/v1/remote/audit",remote_audit,methods=["GET"]),
])