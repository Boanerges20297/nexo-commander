"""NEXO Linux agent bridge to a local proof-only root broker.

Only preview challenge creation and WebAuthn assertion forwarding exist.
No command execution or privileged maintenance endpoint is available.
SO_PEERCRED on the receiving socket authenticates the non-root agent.
"""
import json
import os
import socket
from pathlib import Path
import uuid

SOCKET=Path("/run/nexo-maintenance/maintenance.sock")
MAX_REQUEST=14000
MAX_RESPONSE=12000
ALLOWED=frozenset(("broker_prepare","broker_prove",
                   "readonly_prepare","readonly_complete"))
SCOPES=frozenset({
    ("docker.restart","nexo-gateway"),
    ("docker.restart","nexo-agent-hub"),
    ("systemd.restart","nexo-linux-agent.service"),
    ("git.fetch","nexo-commander"),
})


def _uuid(value):
    if not isinstance(value,str):
        return False
    try:
        return str(uuid.UUID(value))==value
    except ValueError:
        return False


def bridge(job):
    if not isinstance(job,dict) or job.get("operation") not in ALLOWED:
        return {"error":"Unknown maintenance proof operation"}
    if job.get("path","")!="":
        return {"error":"Maintenance proof jobs cannot use paths"}
    op=job["operation"]
    if op.startswith("readonly_") and "job_id" in job and not _uuid(job["job_id"]):
        return {"error":"Invalid queued job identifier"}
    # The queue adds job_id for tracking, never forward it as a broker field.
    job_fields=set(job)-{"job_id"}
    if op.startswith("readonly_") and os.environ.get(
            "NEXO_READONLY_EXEC_ENABLED")!="yes":
        return {"error":"Read-only bridge disabled"}
    if op=="readonly_prepare":
        if job_fields!={"operation","path","envelope"}:
            return {"error":"Unexpected read-only plan fields"}
        envelope=job.get("envelope")
        if not isinstance(envelope,dict) or set(envelope)!={"claims","signature"}:
            return {"error":"Invalid read-only plan attestation"}
        query={"action":"readonly_prepare","envelope":envelope}
    elif op=="readonly_complete":
        if (job_fields!={"operation","path","challenge_id","response","envelope"}
                or not _uuid(job.get("challenge_id"))
                or not isinstance(job.get("response"),dict)
                or not isinstance(job.get("envelope"),dict)):
            return {"error":"Invalid read-only completion"}
        query={"action":"readonly_complete",
               "challenge_id":job["challenge_id"],
               "response":job["response"],"envelope":job["envelope"]}
    elif op=="broker_prepare":
        if not all(_uuid(job.get(field)) for field in ("plan_id","broker_device_id")):
            return {"error":"Invalid maintenance plan or device"}
        operation,target=job.get("requested_operation"),job.get("target")
        if not isinstance(operation,str) or not isinstance(target,str) or (
                operation,target) not in SCOPES:
            return {"error":"Maintenance scope refused"}
        query={"action":"prepare","plan_id":job["plan_id"],
               "device_id":job["broker_device_id"],
               "operation":operation,"target":target}
    else:
        if not _uuid(job.get("challenge_id")) or not isinstance(job.get("response"),dict):
            return {"error":"Invalid broker signature request"}
        query={"action":"prove","challenge_id":job["challenge_id"],
               "response":job["response"]}
    payload=json.dumps(query,sort_keys=True,separators=(",",":"),
                       ensure_ascii=True,allow_nan=False).encode("ascii")
    if len(payload)>MAX_REQUEST:
        return {"error":"Maintenance proof payload too large"}
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(12)
            conn.connect(str(SOCKET))
            conn.sendall(payload)
            conn.shutdown(socket.SHUT_WR)
            reply=bytearray()
            while True:
                chunk=conn.recv(4096)
                if not chunk:break
                reply.extend(chunk)
                if len(reply)>MAX_RESPONSE:
                    raise ValueError("Broker response too large")
        result=json.loads(reply.decode("utf-8"))
        if not isinstance(result,dict) or result.get("executable") is True:
            raise ValueError("Unexpected broker authority response")
        return result
    except (OSError,ValueError,UnicodeError,socket.timeout):
        return {"error":"Independent maintenance verification unavailable"}
