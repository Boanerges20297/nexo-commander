"""NEXO Windows Agent v0.4.1: scoped files and owner-approved bounded processes.

Run once for enrollment/diagnostics: python nexo_agent.py --once
Run continuously: pythonw.exe nexo_agent.py --loop
"""
import argparse
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import platform
import secrets
import socket
import sys
import time
from urllib.request import Request, urlopen
from urllib.parse import urlencode
from project_files import perform, ensure_workspace, cleanup_backups, Refused
from urllib.error import HTTPError, URLError
import uuid

VERSION = "0.4.1"
ENDPOINT = "http://10.8.0.1:18767"
HOME = Path(os.environ.get("LOCALAPPDATA",str(Path.home()))) / "NEXO"
CONFIG = HOME / "agent.json"

def setup_logging():
    HOME.mkdir(parents=True,exist_ok=True)
    logger=logging.getLogger("nexo-agent")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler=RotatingFileHandler(HOME/"agent.log",maxBytes=300_000,backupCount=2,encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
        if sys.stdout is not None:
            logger.addHandler(logging.StreamHandler(sys.stdout))
    return logger

def load_config():
    if CONFIG.is_file():
        state=json.loads(CONFIG.read_text(encoding="utf-8"))
        if not state.get("device_id") or not state.get("secret"):
            raise RuntimeError("existing NEXO state is incomplete; no automatic replacement")
        return state
    state={"device_id":str(uuid.uuid4()),"secret":secrets.token_hex(32),"enrolled":False}
    save_config(state)
    return state

def save_config(state):
    HOME.mkdir(parents=True,exist_ok=True)
    temp=CONFIG.with_suffix(".tmp")
    with open(temp,"w",encoding="utf-8") as handle:
        json.dump(state,handle)
    os.replace(temp,CONFIG)

def post(path,payload,secret=None):
    headers={"Content-Type":"application/json","Accept":"application/json"}
    if secret:
        headers["Authorization"]="Bearer "+secret
    req=Request(ENDPOINT+path,data=json.dumps(payload,ensure_ascii=False).encode("utf-8"),headers=headers,method="POST")
    with urlopen(req,timeout=6) as response:
        return response.status,json.load(response)

def cycle(state,log):
    hostname=socket.gethostname()
    if not state["enrolled"]:
        try:
            code,_=post("/v1/enroll",{
                "device_id":state["device_id"],"hostname":hostname,
                "platform":"Windows","secret":state["secret"],
            })
            if code==201:
                state["enrolled"]=True
                save_config(state)
                log.info("Device enrolled in private NEXO Gateway")
        except HTTPError as exc:
            if exc.code==409:
                # The enrollment response may have been lost. Authenticate via heartbeat.
                log.info("Enrollment exists; checking device credential")
            else:
                raise
    code,_=post("/v1/heartbeat",{"device_id":state["device_id"],"version":VERSION},state["secret"])
    if code==200:
        if not state["enrolled"]:
            state["enrolled"]=True
            save_config(state)
        log.info("Heartbeat acknowledged over WireGuard")
        return True
    return False

def poll_file_job(state,log):
    headers={"Authorization":"Bearer "+state["secret"],"Accept":"application/json"}
    query=urlencode({"device_id":state["device_id"]})
    req=Request(ENDPOINT+"/v1/jobs/next?"+query,headers=headers,method="GET")
    with urlopen(req,timeout=6) as response:
        task=json.load(response).get("job")
    if task is None:
        return
    job=task.get("job_id","")
    operation=task.get("operation","")
    path=task.get("path","")
    # Explicit dispatch: the process operation is separately gated by local consent.
    if operation=="run_process":
        from remote_process import run
        result=run(task.get("argv"),task.get("workdir",""),task.get("timeout_seconds",10))
    elif operation=="search_files":
        from project_search import search_names
        result=search_names(task.get("query"),path,task.get("limit",30))
    else:
        safe_args={k:task[k] for k in ("content","expected_sha256","find","replace","start_line") if k in task}
        result=perform(operation,path,**safe_args)
    post("/v1/jobs/result",{"device_id":state["device_id"],
                            "job_id":job,"result":result},state["secret"])
    log.info("Desktop/Projetos request completed: %s",operation)

def main():
    parser=argparse.ArgumentParser()
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--once",action="store_true")
    group.add_argument("--loop",action="store_true")
    args=parser.parse_args()
    if os.name!="nt":
        print("NEXO Notebook Agent is for Windows",file=sys.stderr)
        return 2
    log=setup_logging()
    state=load_config()
    ensure_workspace()
    # A second --loop process must not create duplicate heartbeats.
    instance_lock=None
    if args.loop:
        import msvcrt
        instance_lock=open(HOME/"agent.lock","a+b")
        if instance_lock.tell()==0:
            instance_lock.write(b"0")
            instance_lock.flush()
        instance_lock.seek(0)
        try:
            msvcrt.locking(instance_lock.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:
            log.info("NEXO Notebook Agent already running; exiting duplicate")
            return 0
    log.info("NEXO Notebook Agent %s started (Desktop/Projetos only)",VERSION)
    next_pulse=0.0
    next_cleanup=0.0
    while True:
        try:
            if time.monotonic()>=next_cleanup:
                cleanup_backups()
                next_cleanup=time.monotonic()+3600
            if time.monotonic()>=next_pulse:
                cycle(state,log)
                next_pulse=time.monotonic()+60
            if args.loop and state.get("enrolled"):
                poll_file_job(state,log)
        except (HTTPError,URLError,TimeoutError,OSError,ValueError,Refused) as exc:
            code=getattr(exc,"code",None)
            log.warning("Private agent channel unavailable: %s",code or type(exc).__name__)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(3)

if __name__=="__main__":
    raise SystemExit(main())
