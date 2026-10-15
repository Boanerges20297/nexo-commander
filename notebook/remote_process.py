"""NEXO controlled remote process runner.

Off by default. An interactive owner must grant a temporary local lease with
'nexo control on'. This is NOT an OS sandbox: approved commands inherit the
logged-in user's privileges, and may access files beyond Desktop/Projetos.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import threading

from project_files import Refused, resolve

HOME = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "NEXO"
GRANT = HOME / "control-grant.json"
AUDIT = HOME / "control-audit.jsonl"
MAX_OUTPUT = 14_000
MAX_COMMAND_BYTES = 4_096
MAX_SECONDS = 12


def active():
    try:
        grant = json.loads(GRANT.read_text(encoding="utf-8"))
        return (grant.get("capability") == "process" and
                isinstance(grant.get("expires_at"), int) and
                time.time() < grant["expires_at"])
    except (OSError, ValueError, TypeError, KeyError):
        return False


def _audit(outcome: str, argv=None):
    # Never persist raw command arguments or their potentially sensitive output.
    try:
        HOME.mkdir(parents=True, exist_ok=True)
        fingerprint = hashlib.sha256(
            json.dumps(argv or [], ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:20]
        with AUDIT.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({
                "at": int(time.time()), "operation": "run_process",
                "outcome": outcome, "argv_sha256_prefix": fingerprint
            }) + "\n")
    except OSError:
        pass


def run(argv, workdir="", timeout_seconds=10):
    """Execute argv directly (never shell=True) with strict time/output bounds."""
    if not active():
        _audit("denied: no local grant", argv)
        return {"error": "Controle remoto desabilitado. Na maquina: nexo control on"}
    if not isinstance(argv, list) or not 1 <= len(argv) <= 32 or not all(
        isinstance(arg, str) and 0 < len(arg) <= 2_000 and "\x00" not in arg
        for arg in argv
    ):
        _audit("denied: invalid argv")
        return {"error": "Argumentos invalidos"}
    if len(json.dumps(argv).encode("utf-8")) > MAX_COMMAND_BYTES:
        return {"error": "Comando excede 4 KB"}
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= MAX_SECONDS:
        return {"error": "Timeout fora de 1..12 segundos"}
    try:
        wd = resolve(workdir)
        if not wd.is_dir():
            raise Refused("Diretorio de trabalho invalido")
    except (Refused, OSError, ValueError) as exc:
        _audit("denied: invalid workdir", argv)
        return {"error": str(exc)[:160]}
    started = time.monotonic()
    try:
        # Drain output continuously but retain at most MAX_OUTPUT bytes in RAM.
        # shell=False prevents implicit interpretation by cmd.exe.
        proc = subprocess.Popen(
            argv, cwd=str(wd), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, shell=False
        )
        captured = bytearray()
        clipped = [False]

        def drain():
            try:
                while True:
                    data = proc.stdout.read(4096)
                    if not data:
                        break
                    remaining = MAX_OUTPUT - len(captured)
                    if remaining:
                        captured.extend(data[:remaining])
                    if len(data) > remaining:
                        clipped[0] = True
            except (OSError, ValueError):
                pass

        pump = threading.Thread(target=drain, daemon=True)
        pump.start()
        timed_out = False
        try:
            proc.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            proc.wait()
        pump.join(timeout=2)
        proc.stdout.close()
        if timed_out:
            _audit("timeout", argv)
            return {"error": "Comando atingiu o limite de tempo", "timeout_seconds": timeout_seconds}
        _audit("completed", argv)
        return {
            "exit_code": proc.returncode,
            "output": bytes(captured).decode("utf-8", errors="replace"),
            "truncated": bool(clipped[0]),
            "duration_ms": int((time.monotonic() - started) * 1000)
        }
    except (OSError, ValueError) as exc:
        _audit("error", argv)
        return {"error": f"Falha ao iniciar comando: {type(exc).__name__}"}
