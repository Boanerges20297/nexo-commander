"""Root-agent Docker broker. No shell, no arbitrary argv, no Docker secrets/Env dump.

A gateway-issued, fixed-schema job is validated AGAIN here before invoking Docker.
Only constrained diagnostics and owner-approved start/restart/connect are supported.
"""
import re
import subprocess

IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\Z")
QUERIES = frozenset(("containers", "container", "network", "logs", "sti-vpn"))
OPERATIONS = frozenset(("container.start", "container.restart", "network.connect", "sti-vpn.reconcile"))
LOG_SECRET = re.compile(
    r"(?i)(\b(?:token|password|passwd|secret|api[_-]?key|authorization)"
    r"\s*[:=]\s*)([^\s,;&]+)"
)
BEARER = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/-]{8,}")

JSON_SECRET = re.compile(
    r"""(?i)(["'](?:password|passwd|token|secret|api[_-]?key|authorization)["']\s*:\s*["'])([^"']+)(["'])"""
)


def _safe(job):
    if not isinstance(job, dict) or set(job) - {"job_id", "action", "kind", "target", "network"}:
        raise ValueError("Unexpected Docker job field")
    kind, target, network = (
        job.get("kind"), job.get("target", ""), job.get("network", ""))
    if kind not in QUERIES | OPERATIONS or not isinstance(target, str) or not isinstance(network, str):
        raise ValueError("Unsupported Docker request")
    action = job.get("action")
    if action != ("docker_query" if kind in QUERIES else "docker_mutate"):
        raise ValueError("Docker privilege class mismatch")
    if kind in ("containers", "sti-vpn", "sti-vpn.reconcile"):
        if target or network:
            raise ValueError("Fixed-scope task accepts no arguments")
    elif not IDENT.fullmatch(target):
        raise ValueError("Invalid Docker target")
    if kind == "network.connect":
        if not IDENT.fullmatch(network):
            raise ValueError("Invalid Docker network")
    elif network:
        raise ValueError("Unexpected Docker network")
    return kind, target, network


def command(job):
    kind, target, network = _safe(job)
    if kind == "sti-vpn":
        return ["python3", "/opt/nexo-commander/scripts/nexo_peer_access.py", "check"]
    if kind == "sti-vpn.reconcile":
        return ["python3", "/opt/nexo-commander/scripts/nexo_peer_access.py", "apply"]
    if kind == "containers":
        return ["docker", "ps", "-a", "--format",
                "{{.Names}} | {{.Status}} | {{.Image}}"]
    if kind == "container":
        return ["docker", "inspect", "--format",
                "state={{.State.Status}} health={{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}} "
                "restarts={{.RestartCount}} ports={{json .NetworkSettings.Ports}} "
                "networks={{range $n,$v := .NetworkSettings.Networks}}{{$n}}={{$v.IPAddress}} {{end}}",
                target]
    if kind == "network":
        return ["docker", "network", "inspect", "--format",
                "{{.Name}} | {{range .Containers}}{{.Name}}={{.IPv4Address}} {{end}}",
                target]
    if kind == "logs":
        return ["docker", "logs", "--tail", "25", target]
    if kind == "container.start":
        return ["docker", "start", target]
    if kind == "container.restart":
        return ["docker", "restart", "-t", "4", target]
    if kind == "network.connect":
        return ["docker", "network", "connect", network, target]
    raise ValueError("Unsupported operation")


def handle(job, *, runner=subprocess.run):
    try:
        argv = command(job)
    except ValueError as exc:
        return {"error": str(exc)}
    try:
        result = runner(argv, shell=False, text=True, capture_output=True,
                        timeout=9, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return {"error": "Docker diagnostic unavailable or timed out"}
    output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
    # Redact the full bearer token BEFORE the generic Authorization key.
    # Otherwise the generic rule would only hide the word "Bearer".
    output = BEARER.sub(lambda m: m.group(1) + "[redacted]", output)
    output = JSON_SECRET.sub(lambda m: m.group(1) + "[redacted]" + m.group(3), output)
    output = LOG_SECRET.sub(lambda m: m.group(1) + "[redacted]", output)
    return {"ok": result.returncode == 0,
            "operation": job["kind"],
            "exit_code": result.returncode,
            "output": output[:12000],
            "truncated": len(output) > 12000}
