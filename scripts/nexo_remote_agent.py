#!/usr/bin/env python3
"""NEXO Remote resident terminal agent.

The agent can run in foreground for diagnostics or as a resident OS service.
Every shell inherits the OS identity of this agent process. NEXO performs no
privilege escalation.
"""
import argparse
import atexit
import getpass
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid

MAX_SESSIONS = 4
MAX_BUFFER = 262_144
SESSION_IDLE_SECONDS = 1800


def default_config():
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "NEXO" / "agent.json"
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    if credentials:
        candidate = Path(credentials) / "agent.json"
        if candidate.is_file():
            return candidate
    return Path("/etc/nexo/linux-agent.json")


def default_endpoint():
    return "http://10.8.0.1:18767" if os.name == "nt" else "http://172.16.4.21:8001"


def default_log():
    if os.name == "nt":
        root=Path(os.environ.get("LOCALAPPDATA",str(Path.home()))) / "NEXO"
    else:
        root=Path(os.environ.get(
            "XDG_STATE_HOME",str(Path.home()/".local"/"state"))) / "nexo"
    return root / "remote.log"


def setup_logging(path, console=True):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    log=logging.getLogger("nexo-remote")
    log.setLevel(logging.INFO)
    log.handlers.clear()
    file_handler=RotatingFileHandler(
        path,maxBytes=500_000,backupCount=3,encoding="utf-8")
    file_handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(file_handler)
    if console and sys.stdout is not None:
        stream=logging.StreamHandler(sys.stdout)
        stream.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(stream)
    return log


def default_shell():
    if os.name == "nt":
        import shutil
        return shutil.which("powershell.exe") or shutil.which("cmd.exe") or "cmd.exe"
    return os.environ.get("SHELL") or "/bin/sh"


class TerminalSession:
    def __init__(self, shell=None, rows=30, cols=120, expires_at=None):
        self.id = str(uuid.uuid4())
        self.shell = shell or default_shell()
        self.created = time.monotonic()
        self.last_used = self.created
        self.expires_at = expires_at
        self._lock = threading.Lock()
        self._buffer = bytearray()
        self._closed = False
        self._posix_master = None
        if os.name == "nt":
            self._start_windows()
        else:
            self._start_posix(rows, cols)

    def _append(self, data):
        if not data:
            return
        with self._lock:
            self._buffer.extend(data)
            if len(self._buffer) > MAX_BUFFER:
                del self._buffer[:len(self._buffer) - MAX_BUFFER]

    def _start_windows(self):
        # Keep the remote shell attached to our pipes, not the user's desktop.
        flags = (getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                 | getattr(subprocess, "CREATE_NO_WINDOW", 0))
        argv = [self.shell]
        base = os.path.basename(self.shell).lower()
        if "powershell" in base:
            argv += ["-NoLogo", "-NoProfile", "-NoExit"]
        elif base in ("cmd.exe", "cmd"):
            argv += ["/Q", "/K"]
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, bufsize=0, creationflags=flags,
            cwd=os.getcwd(), env=os.environ.copy()
        )
        def pump():
            try:
                while True:
                    chunk = self.proc.stdout.read(4096)
                    if not chunk:
                        break
                    self._append(chunk)
            except (OSError, ValueError):
                pass
        self._reader = threading.Thread(target=pump, daemon=True)
        self._reader.start()

    def _start_posix(self, rows, cols):
        import fcntl
        import pty
        import struct
        import termios
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))
        self.proc = subprocess.Popen(
            [self.shell, "-i"], stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True, close_fds=True,
            cwd=os.getcwd(), env=os.environ.copy()
        )
        os.close(slave)
        flags = fcntl.fcntl(master, fcntl.F_GETFL)
        fcntl.fcntl(master, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        self._posix_master = master

    def _pump_posix(self):
        if self._posix_master is None:
            return
        while True:
            try:
                chunk = os.read(self._posix_master, 4096)
                if not chunk:
                    break
                self._append(chunk)
            except BlockingIOError:
                break
            except OSError:
                break

    def read(self, limit=24_000):
        self.last_used = time.monotonic()
        if os.name != "nt":
            self._pump_posix()
        with self._lock:
            chunk = bytes(self._buffer[:limit])
            del self._buffer[:len(chunk)]
        return {
            "session_id": self.id,
            "output": chunk.decode("utf-8", errors="replace"),
            "running": self.proc.poll() is None,
            "exit_code": self.proc.poll(),
            "truncated_pending": len(self._buffer) > 0,
        }

    def write(self, text):
        if self.proc.poll() is not None:
            return {"error": "Terminal já encerrou", "session_id": self.id}
        raw = text.encode("utf-8")
        if self._posix_master is not None:
            os.write(self._posix_master, raw)
        else:
            self.proc.stdin.write(raw)
            self.proc.stdin.flush()
        self.last_used = time.monotonic()
        return {"session_id": self.id, "accepted_bytes": len(raw)}

    def resize(self, rows, cols):
        self.last_used = time.monotonic()
        if self._posix_master is None:
            return {"session_id": self.id, "resized": False,
                    "note": "ConPTY resize não está ativo nesta versão"}
        import fcntl
        import struct
        import termios
        fcntl.ioctl(self._posix_master, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))
        return {"session_id": self.id, "resized": True,
                "rows": rows, "cols": cols}

    def interrupt(self):
        if self.proc.poll() is not None:
            return {"session_id": self.id, "running": False}
        if self._posix_master is not None:
            os.write(self._posix_master, b"\x03")
        else:
            try:
                self.proc.send_signal(signal.CTRL_BREAK_EVENT)
            except (AttributeError, OSError):
                self.proc.terminate()
        self.last_used = time.monotonic()
        return {"session_id": self.id, "interrupted": True}

    def close(self):
        if self._closed:
            return {"session_id": self.id, "closed": True}
        self._closed = True
        if self.proc.poll() is None:
            try:
                if os.name != "nt":
                    os.killpg(self.proc.pid, signal.SIGTERM)
                else:
                    self.proc.terminate()
                self.proc.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    if os.name != "nt":
                        os.killpg(self.proc.pid, signal.SIGKILL)
                    else:
                        self.proc.kill()
                except OSError:
                    pass
                try:
                    self.proc.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        if self._posix_master is not None:
            try:
                os.close(self._posix_master)
            except OSError:
                pass
            self._posix_master = None
        return {"session_id": self.id, "closed": True,
                "exit_code": self.proc.poll()}


class SessionManager:
    def __init__(self):
        self.sessions = {}
        # Renewed in owner-approved batches; existing shells are never evicted.
        self.quota_generation = 0
        self.quota_limit = MAX_SESSIONS

    def cleanup(self):
        now = time.monotonic()
        for sid, session in list(self.sessions.items()):
            if (session.proc.poll() is not None and now - session.last_used > 60
                    or now - session.last_used > SESSION_IDLE_SECONDS
                    or session.expires_at is not None and time.time()>=session.expires_at):
                session.close()
                self.sessions.pop(sid, None)

    def handle(self, job):
        self.cleanup()
        action = job.get("action")
        sid = job.get("session_id", "")
        if action == "start":
            expires_at = job.get("expires_at")
            if expires_at is not None:
                if (type(expires_at) is not int or
                    not time.time() < expires_at <= time.time() + 901):
                    return {"error": "Invalid privileged lease expiry"}
            renewed = False
            if len(self.sessions) >= self.quota_limit:
                # Only the gateway can attach this field to an owner-approved
                # start job. Old approvals cannot extend the next generation.
                requested = job.get("capacity_renewal_generation")
                if type(requested) is not int or requested != self.quota_generation:
                    return {
                        "error": "Limite de sessões atingido",
                        "status": "capacity_exhausted",
                        "generation": self.quota_generation,
                        "active_sessions": len(self.sessions),
                        "session_limit": self.quota_limit,
                    }
                renewed = True
            # Do not consume a quota generation if the shell fails to spawn.
            session = TerminalSession(expires_at=expires_at)
            if renewed:
                self.quota_generation += 1
                self.quota_limit += MAX_SESSIONS
            self.sessions[session.id] = session
            return {"session_id": session.id, "shell": session.shell,
                    "pid": session.proc.pid, "running": True,
                    "capacity_renewed": renewed,
                    "generation": self.quota_generation,
                    "session_limit": self.quota_limit}
        if action in ("docker_query", "docker_mutate"):
            if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0:
                return {"error": "Docker broker requires the enrolled Linux root service"}
            from nexo_docker_ops import handle as handle_docker
            return handle_docker(job)
        session = self.sessions.get(sid)
        if not session:
            return {"error": "Sessão de terminal não encontrada",
                    "session_id": sid}
        if action == "read":
            return session.read()
        if action == "input":
            return session.write(job.get("data", ""))
        if action == "interrupt":
            return session.interrupt()
        if action == "resize":
            return session.resize(int(job.get("rows", 30)),
                                  int(job.get("cols", 120)))
        if action == "close":
            result = session.close()
            self.sessions.pop(sid, None)
            return result
        return {"error": "Ação de terminal desconhecida"}

    def close_all(self):
        for session in list(self.sessions.values()):
            session.close()
        self.sessions.clear()


def request_json(endpoint, route, secret, *, method="POST", body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        endpoint + route, data=data,
        headers={"Authorization": "Bearer " + secret,
                 "Content-Type": "application/json",
                 "Accept": "application/json"},
        method=method
    )
    with urllib.request.urlopen(req, timeout=8) as response:
        return json.load(response)


def write_heartbeat_marker(log_file, *, device_id, instance_id, now=None):
    """Atomic non-secret local proof that the remote control channel responded.

    Used by the Windows watchdog to detect a *hung agent*, not a dropped VPN.
    Always store next to this agent's unique logfile (root/user isolation).
    """
    timestamp = int(time.time()) if now is None else int(now)
    health = Path(log_file).with_suffix(".health.json")
    path_tmp = health.with_name(health.name + ".tmp")
    record = {
        "last_ok_utc": timestamp,
        "device_id": device_id,
        "instance_id": instance_id,
    }
    path_tmp.write_text(json.dumps(record, sort_keys=True), encoding="utf-8")
    os.replace(path_tmp, health)


def show_audit(endpoint, device_id, secret, limit=30):
    query=urllib.parse.urlencode({"device_id":device_id,"limit":limit})
    result=request_json(
        endpoint,"/v1/remote/audit?"+query,secret,method="GET")
    integrity=result.get("integrity",{})
    print("Auditoria NEXO Remote")
    print("Integridade:", "OK" if integrity.get("ok") else "FALHA")
    events=result.get("events") or []
    if not events:
        print("Sem eventos de terminal.")
        return 0
    for event in reversed(events):
        when=time.strftime(
            "%Y-%m-%d %H:%M:%S",time.localtime(event["occurred_at"]))
        command=str(event.get("command","")).replace("\r"," ").replace(
            "\n"," ↵ ").strip()
        print(f"{when}  {event.get('risk','?'):11} "
              f"{event.get('event','?'):18} {command}")
        print("  sha256="+str(event.get("command_sha256","")))
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="NEXO Remote resident terminal agent")
    parser.add_argument("--config", default=str(default_config()))
    parser.add_argument("--endpoint", default=default_endpoint())
    parser.add_argument("--log-file", default=str(default_log()))
    parser.add_argument("--service", action="store_true",
                        help="resident mode; log to file instead of console")
    parser.add_argument("--audit", action="store_true",
                        help="show this device's recent terminal audit and exit")
    parser.add_argument("--limit", type=int, default=30,
                        help="audit rows to show (1..100)")
    args = parser.parse_args()
    if not 1 <= args.limit <= 100:
        parser.error("--limit must be between 1 and 100")
    log=setup_logging(args.log_file,console=not args.service)

    state = json.loads(Path(args.config).read_text(encoding="utf-8"))
    device_id = str(uuid.UUID(str(state["device_id"])))
    secret = str(state["secret"])
    if args.audit:
        if args.service:
            parser.error("--audit cannot be combined with --service")
        return show_audit(args.endpoint,device_id,secret,args.limit)
    instance_id = str(uuid.uuid4())
    manager = SessionManager()
    atexit.register(manager.close_all)
    launcher = getpass.getuser()
    shell = default_shell()
    system = platform.system() or os.name

    identity=launcher
    if hasattr(os,"geteuid"):
        identity += " uid="+str(os.geteuid())
    log.info("NEXO Remote started; identity=%s platform=%s shell=%s pid=%s",
             identity,system,shell,os.getpid())
    if not args.service:
        log.info("Foreground diagnostics mode. Ctrl+C stops remote access.")

    next_heartbeat = 0.0
    next_health_marker = 0.0
    while True:
        try:
            manager.cleanup()
            now = time.monotonic()
            if now >= next_heartbeat:
                response = request_json(args.endpoint, "/v1/remote/heartbeat", secret,
                    body={"device_id": device_id, "instance_id": instance_id,
                          "launcher_user": launcher, "platform": system,
                          "shell": shell, "pid": os.getpid()})
                if not response.get("ok"):
                    raise RuntimeError(response.get("error", "heartbeat recusado"))
                next_heartbeat = now + 4
            query = urllib.parse.urlencode({
                "device_id": device_id, "instance_id": instance_id})
            response = request_json(
                args.endpoint, "/v1/remote/next?" + query, secret, method="GET")
            # Mark only a successful full round-trip. Never declare online
            # merely because the Windows process exists.
            if time.monotonic() >= next_health_marker:
                try:
                    write_heartbeat_marker(
                        args.log_file, device_id=device_id, instance_id=instance_id)
                except OSError:
                    log.warning("NEXO health marker unavailable")
                next_health_marker = time.monotonic() + 15
            if response.get("revoke_all"):
                manager.close_all()
            job = response.get("job")
            if job:
                try:
                    result = manager.handle(job)
                except Exception as exc:
                    log.exception("local job failed: %s",type(exc).__name__)
                    result = {"error": "Falha local: " + type(exc).__name__}
                request_json(args.endpoint, "/v1/remote/result", secret,
                    body={"device_id": device_id, "instance_id": instance_id,
                          "job_id": job["job_id"], "result": result})
            time.sleep(0.20)
        except KeyboardInterrupt:
            log.info("NEXO Remote stopped from console")
            break
        except Exception as exc:
            log.warning("control channel unavailable: %s",type(exc).__name__)
            time.sleep(2)
    manager.close_all()
    log.info("NEXO Remote stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
