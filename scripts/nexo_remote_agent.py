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
import urllib.error
import urllib.parse
import urllib.request
import uuid

MAX_SESSIONS = 4
MAX_BUFFER = 262_144
SESSION_IDLE_SECONDS = 1800
ORDINARY_RETENTION_SECONDS = 3600
ORDINARY_MAX_AGE_SECONDS = 14400
SESSION_TOMBSTONE_SECONDS = 300
MAX_TOMBSTONES = 64
HEARTBEAT_SECONDS = 4
HTTP_TIMEOUT_SECONDS = 8
RETRY_SECONDS = 2
RESULT_RETRY_LIMIT_SECONDS = 300
POLL_SECONDS = 0.20
HEALTH_MARKER_SECONDS = 15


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
    def __init__(self, shell=None, rows=30, cols=120, expires_at=None, preserve=False):
        self.id = str(uuid.uuid4())
        self.shell = shell or default_shell()
        self.created = time.monotonic()
        self.last_used = self.created
        self.expires_at = expires_at
        self.preserve = preserve is True and expires_at is None
        self.last_io = self.created
        self.dropped_bytes = 0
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
            self.last_io = time.monotonic()
            self._buffer.extend(data)
            if len(self._buffer) > MAX_BUFFER:
                excess = len(self._buffer) - MAX_BUFFER
                self.dropped_bytes += excess
                del self._buffer[:excess]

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
            finally:
                # The reader owns stdout; closing it here avoids racing a
                # blocking pipe read from the session manager.
                self.proc.stdout.close()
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
        # Bound each pump so sustained output cannot monopolize the executor.
        for _ in range(64):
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
            dropped = self.dropped_bytes
            more = bool(self._buffer)
        return {
            "session_id": self.id,
            "output": chunk.decode("utf-8", errors="replace"),
            "running": self.proc.poll() is None,
            "exit_code": self.proc.poll(),
            "truncated_pending": more,
            "dropped_bytes_total": dropped,
        }

    def write(self, text):
        if self.proc.poll() is not None:
            return {"error": "Terminal já encerrou", "session_id": self.id}
        raw = text.encode("utf-8")
        if self._posix_master is not None:
            accepted = os.write(self._posix_master, raw)
        else:
            accepted = self.proc.stdin.write(raw)
            self.proc.stdin.flush()
        self.last_used = time.monotonic()
        if type(accepted) is int and accepted > 0:
            self.last_io = self.last_used
        if type(accepted) is not int or accepted != len(raw):
            # A partial input may already have changed shell state. Do not
            # retry it automatically or report a full acknowledgement.
            return {"session_id": self.id,
                    "accepted_bytes": accepted if type(accepted) is int else 0,
                    "error": "Entrega parcial ao terminal; verifique antes de reenviar"}
        return {"session_id": self.id, "accepted_bytes": accepted}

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
        if os.name == "nt" and self.proc.poll() is not None:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
            reader = getattr(self, "_reader", None)
            if reader is not None:
                reader.join(timeout=0.5)
        return {"session_id": self.id, "closed": True,
                "exit_code": self.proc.poll()}


class SessionManager:
    def __init__(self):
        self.sessions = {}
        self.expired = {}
    def _retire(self, sid, session, reason):
        session.close()
        self.sessions.pop(sid, None)
        self.expired[sid] = (time.monotonic(), reason)
        while len(self.expired) > MAX_TOMBSTONES:
            self.expired.pop(next(iter(self.expired)))
    def cleanup(self):
        now = time.monotonic()
        for sid, (stamp, _) in list(self.expired.items()):
            if now - stamp >= SESSION_TOMBSTONE_SECONDS:
                self.expired.pop(sid, None)
        for sid, session in list(self.sessions.items()):
            reason = None
            # Privileged lease must win over every retention condition.
            if session.expires_at is not None and time.time() >= session.expires_at:
                reason = "lease_expired"
            elif session.preserve:
                if os.name != "nt":
                    session._pump_posix()
                with session._lock:
                    last_io = session.last_io
                    buffered = bool(session._buffer)
                if now - session.created >= ORDINARY_MAX_AGE_SECONDS:
                    reason = "maximum_age"
                elif session.proc.poll() is not None:
                    if now - last_io >= (SESSION_TOMBSTONE_SECONDS if buffered else 60):
                        reason = "process_exited"
                elif now - last_io >= ORDINARY_RETENTION_SECONDS:
                    reason = "retention_expired"
            elif session.proc.poll() is not None and now - session.last_used > 60:
                reason = "process_exited"
            elif now - session.last_used > SESSION_IDLE_SECONDS:
                reason = "idle_expired"
            if reason:
                self._retire(sid, session, reason)
    def handle(self, job):
        self.cleanup()
        action = job.get("action")
        sid = job.get("session_id", "")
        if action == "start":
            if len(self.sessions) >= MAX_SESSIONS:
                return {"error": "Limite de sessões atingido"}
            expires_at=job.get("expires_at")
            if expires_at is not None:
                if (type(expires_at) is not int or
                    not time.time()<expires_at<=time.time()+901):
                    return {"error":"Invalid privileged lease expiry"}
            session = TerminalSession(expires_at=expires_at,
                                      preserve=job.get("_preserve_session") is True)
            self.sessions[session.id] = session
            return {"session_id": session.id, "shell": session.shell,
                    "pid": session.proc.pid, "running": True}
        if action in ("docker_query", "docker_mutate"):
            if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() != 0:
                return {"error": "Docker broker requires the enrolled Linux root service"}
            from nexo_docker_ops import handle as handle_docker
            return handle_docker(job)
        session = self.sessions.get(sid)
        if not session and sid in self.expired:
            return {"status":"session_expired", "error":"Sessao de terminal encerrada",
                    "session_id":sid, "reason":self.expired[sid][1]}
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
        self.expired.clear()


def request_json(endpoint, route, secret, *, method="POST", body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        endpoint + route, data=data,
        headers={"Authorization": "Bearer " + secret,
                 "Content-Type": "application/json",
                 "Accept": "application/json"},
        method=method
    )
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as response:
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


class ExecutorStatus:
    def __init__(self):
        self._lock = threading.Lock()
        self._phase = "startup"
        self._since = int(time.time())
    def set(self, phase):
        with self._lock:
            if self._phase != phase:
                self._phase = phase
                self._since = int(time.time())
    def snapshot(self):
        with self._lock:
            return {"executor_phase": self._phase, "phase_since_utc": self._since}
def write_runtime_marker(log_file, identity, executor, heartbeat_state, last_ok):
    """Local diagnostic only, never a proof of authorization or remote health."""
    path = Path(log_file).with_suffix(".runtime.json")
    temporary = path.with_name(path.name + ".tmp")
    record = {"pid": os.getpid(), "instance_id": identity["instance_id"],
              "updated_utc": int(time.time()), "heartbeat_state": heartbeat_state,
              "last_ok_utc": last_ok, **executor.snapshot()}
    temporary.write_text(json.dumps(record, sort_keys=True), encoding="utf-8")
    os.replace(temporary, path)
def _transport_error(exc):
    # Log only exception class and numeric transport details, never URL,
    # headers, credentials, response content or terminal output.
    detail = getattr(exc, "code", None)
    if type(detail) is int:
        return f"{type(exc).__name__} HTTP={detail}"
    reason = getattr(exc, "reason", exc)
    detail = getattr(reason, "winerror", None) or getattr(reason, "errno", None)
    return (f"{type(exc).__name__} errno={detail}" if type(detail) is int
            else type(exc).__name__)
def heartbeat_loop(endpoint, secret, identity, log_file, log, stop, ready, executor):
    """Independent authenticated liveness; never touches shell state or leases."""
    next_marker = 0.0
    next_runtime = 0.0
    last_ok = None
    degraded = False
    while not stop.is_set():
        started = time.monotonic()
        try:
            response = request_json(endpoint, "/v1/remote/heartbeat", secret,
                                    body=identity)
            if response.get("ok") is not True:
                raise RuntimeError("heartbeat rejected")
            if stop.is_set():
                break
            if degraded:
                log.info("heartbeat channel recovered")
            degraded = False
            last_ok = int(time.time())
            ready.set()
            if time.monotonic() >= next_marker:
                try:
                    write_heartbeat_marker(log_file, device_id=identity["device_id"],
                                           instance_id=identity["instance_id"])
                except OSError:
                    log.warning("NEXO health marker unavailable")
                next_marker = time.monotonic() + HEALTH_MARKER_SECONDS
            delay = max(0.0, HEARTBEAT_SECONDS - (time.monotonic() - started))
        except Exception as exc:
            ready.clear()
            degraded = True
            log.warning("heartbeat channel unavailable: %s", _transport_error(exc))
            delay = RETRY_SECONDS
        if not stop.is_set() and time.monotonic() >= next_runtime:
            try:
                write_runtime_marker(log_file, identity, executor,
                                     "reconnecting" if degraded else "connected", last_ok)
            except OSError:
                log.warning("NEXO runtime marker unavailable")
            next_runtime = time.monotonic() + HEALTH_MARKER_SECONDS
        stop.wait(delay)
    ready.clear()
def run_agent_loop(endpoint, secret, identity, log_file, manager, log, *, stop=None):
    """Single serial executor plus an independent heartbeat channel.
    Shell operations remain ordered; no worker executes two terminal jobs
    concurrently. Heartbeats never renew input authorization or root leases.
    """
    stop = stop if stop is not None else threading.Event()
    ready = threading.Event()
    executor = ExecutorStatus()
    heartbeat = threading.Thread(
        target=heartbeat_loop, name="nexo-heartbeat", daemon=True,
        args=(endpoint, secret, identity, log_file, log, stop, ready, executor))
    query = urllib.parse.urlencode({
        "device_id": identity["device_id"], "instance_id": identity["instance_id"]})
    heartbeat.start()
    degraded = False
    pending = None
    pending_until = 0.0
    try:
        while not stop.is_set():
            phase = "cleanup"
            executor.set(phase)
            try:
                manager.cleanup()
                if pending is not None and time.monotonic() >= pending_until:
                    log.warning("terminal result recovery expired; outcome uncertain")
                    pending = None
                executor.set("waiting_heartbeat")
                if not ready.wait(POLL_SECONDS) or stop.is_set():
                    continue
                if pending is not None:
                    phase = "result_retry"
                    executor.set(phase)
                    response = request_json(endpoint, "/v1/remote/result", secret, body=pending)
                    if response.get("accepted") is not True:
                        raise RuntimeError("result not acknowledged")
                    pending = None
                    log.info("terminal result recovered without reexecution")
                    continue
                phase = "poll"
                executor.set(phase)
                response = request_json(endpoint, "/v1/remote/next?" + query,
                                        secret, method="GET")
                if degraded:
                    log.info("terminal channel recovered")
                degraded = False
                if response.get("revoke_all"):
                    manager.close_all()
                job = response.get("job")
                if job:
                    phase = "execution"
                    executor.set(phase)
                    try:
                        result = manager.handle(job)
                    except Exception as exc:
                        log.exception("local job failed: %s", type(exc).__name__)
                        result = {"error": "Falha local: " + type(exc).__name__}
                    phase = "result"
                    executor.set(phase)
                    body = {"device_id": identity["device_id"],
                            "instance_id": identity["instance_id"],
                            "job_id": job["job_id"], "result": result}
                    if job.get("_recover_result") is True and identity.get("launcher_user") != "root":
                        pending = body
                        pending_until = time.monotonic() + RESULT_RETRY_LIMIT_SECONDS
                    response = request_json(endpoint, "/v1/remote/result", secret, body=body)
                    if response.get("accepted") is not True:
                        raise RuntimeError("result not acknowledged")
                    pending = None
                executor.set("idle")
                stop.wait(POLL_SECONDS)
            except Exception as exc:
                degraded = True
                log.warning("terminal channel unavailable (%s): %s",
                            phase, _transport_error(exc))
                if pending is not None and phase in ("result", "result_retry"):
                    code = getattr(exc, "code", None)
                    if type(code) is int and 400 <= code < 500 and code not in (408,429):
                        # Auth/revocation, unknown/expired job or invalid body:
                        # do not keep submitting a permanently rejected result.
                        pending = None
                        log.warning("terminal result rejected; outcome uncertain")
                executor.set("reconnecting")
                stop.wait(RETRY_SECONDS)
    finally:
        stop.set()
        heartbeat.join(timeout=HTTP_TIMEOUT_SECONDS + 1)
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

    identity_payload = {"device_id": device_id, "instance_id": instance_id,
                        "launcher_user": launcher, "platform": system,
                        "shell": shell, "pid": os.getpid()}
    try:
        run_agent_loop(args.endpoint, secret, identity_payload, args.log_file,
                       manager, log)
    except KeyboardInterrupt:
        log.info("NEXO Remote stopped from console")
    finally:
        manager.close_all()
    log.info("NEXO Remote stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
