"""Read-only Linux observer for a non-root NEXO agent.

The observer runs separately from the device polling agent. Only exact,
predefined Docker inventory and NEXO journal queries are accepted. All
requests arrive over a local Unix socket verified with SO_PEERCRED.
No arbitrary process, shell, write or administration operation exists.
"""
import json
import os
from pathlib import Path
import pwd
import socket
import stat
import struct
import subprocess

SOCKET = Path("/run/nexo-observer/observer.sock")
CLIENT_USER = "nexo-agent"
MAX_REQUEST = 2048
MAX_RESULT = 17000
ALLOWED = frozenset({
    ("docker", "ps"),
    ("docker", "ps", "-a"),
    ("docker", "version"),
    ("docker", "images"),
    ("docker", "ps", "--filter", "name=nexo", "--format",
     "{{.Names}} {{.Status}}"),
    ("journalctl", "--unit=nexo-linux-agent.service", "--lines=20",
     "--no-pager", "--output=cat"),
})
BINARIES = {"docker": "/usr/bin/docker", "journalctl": "/usr/bin/journalctl"}
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C.UTF-8",
       "DOCKER_CONFIG": "/nonexistent",
       "DOCKER_HOST": "unix:///var/run/docker.sock",
       "SYSTEMD_PAGER": "cat"}


def allowed(argv):
    return (isinstance(argv, list)
            and all(type(value) is str for value in argv)
            and tuple(argv) in ALLOWED)


def inspect(argv):
    if not allowed(argv):
        raise ValueError("Observer command refused")
    command = [BINARIES[argv[0]], *argv[1:]]
    output = subprocess.run(command, cwd="/", stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, errors="replace",
                            timeout=8, shell=False, check=False, env=ENV)
    return {"exit_code": output.returncode,
            "stdout": output.stdout[:12000], "stderr": output.stderr[:2000],
            "truncated": len(output.stdout)>12000 or len(output.stderr)>2000}


def peer_uid(conn):
    length = struct.calcsize("3i")
    data = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, length)
    return struct.unpack("3i", data)[1]


def handle(conn, uid):
    try:
        if peer_uid(conn) != uid:
            return {"error": "Peer not authorized"}
        conn.settimeout(3)
        data = bytearray()
        while True:
            block = conn.recv(4096)
            if not block:
                break
            data.extend(block)
            if len(data)>MAX_REQUEST:
                raise ValueError("Oversized request")
        request = json.loads(data.decode("utf-8"))
        if not isinstance(request, dict) or set(request) != {"argv"}:
            raise ValueError("Invalid observer request")
        return inspect(request["argv"])
    except (OSError, ValueError, UnicodeError, socket.timeout) as error:
        return {"error": "Observer refused request: " + type(error).__name__}


def main():
    if os.geteuid() != 0:
        raise RuntimeError("Observer requires its separate privileged service")
    uid = pwd.getpwnam(CLIENT_USER).pw_uid
    group = pwd.getpwnam(CLIENT_USER).pw_gid
    parent = SOCKET.parent
    if not parent.is_dir() or parent.is_symlink():
        raise RuntimeError("RuntimeDirectory unavailable")
    directory = parent.stat()
    if directory.st_uid != 0 or directory.st_gid != group:
        raise RuntimeError("Unsafe RuntimeDirectory owner/group")
    if SOCKET.exists() or SOCKET.is_symlink():
        raise RuntimeError("Observer socket path occupied")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(SOCKET))
        os.chown(SOCKET, 0, group)
        os.chmod(SOCKET, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IWGRP)
        listener.listen(8)
        try:
            while True:
                conn, _ = listener.accept()
                with conn:
                    response = handle(conn, uid)
                    raw = json.dumps(response, ensure_ascii=False).encode("utf-8")
                    conn.sendall(raw[:MAX_RESULT])
        finally:
            SOCKET.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
