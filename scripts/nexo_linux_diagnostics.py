"""Linux NEXO diagnostic subprocess gate.

Runs only immutable, explicitly enumerated read-only argv tuples. This file
is loaded by the VPS agent; it does not expose a shell, Docker API, service
mutations, or arbitrary environment variables to remote clients.

IMPORTANT: the systemd agent currently runs as root. These fixed commands
are NOT a general-purpose security sandbox. Broader access requires a
dedicated least-privileged broker with independent destructive-action consent.
"""
import os
import subprocess
import time

MAX_SECONDS = 12

# The gateway has a superset (including Windows-specific Python aliases).
LINUX_COMMANDS = frozenset({
    ("uname", "-a"), ("uname", "-s"), ("uname", "-r"),
    ("python3", "--version"),
    ("git", "status"), ("git", "status", "--short"),
    ("git", "rev-parse", "--show-toplevel"),
    ("git", "branch", "--show-current"),
    ("docker", "ps"), ("docker", "ps", "-a"),
    ("docker", "version"), ("docker", "images"),
    ("docker", "ps", "--filter", "name=nexo", "--format",
     "{{.Names}} {{.Status}}"),
    ("systemctl", "is-active", "nexo-linux-agent.service"),
    ("systemctl", "is-enabled", "nexo-linux-agent.service"),
    ("journalctl", "--unit=nexo-linux-agent.service", "--lines=20",
     "--no-pager", "--output=cat"),
})

# Fixed, minimal environment; neither the caller nor a Git config may override
# process path, custom hooks, alternate Docker endpoints, or CLI plugins.
SAFE_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/nonexistent",
    "LC_ALL": "C.UTF-8",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_COUNT": "2",
    "GIT_CONFIG_KEY_0": "core.fsmonitor",
    "GIT_CONFIG_VALUE_0": "false",
    "GIT_CONFIG_KEY_1": "diff.external",
    "GIT_CONFIG_VALUE_1": "",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_PAGER": "cat",
    "GIT_TERMINAL_PROMPT": "0",
    "DOCKER_CONFIG": "/nonexistent",
    "DOCKER_HOST": "unix:///var/run/docker.sock",
    "SYSTEMD_PAGER": "cat",
}


def allowed(argv):
    return (isinstance(argv, list)
            and all(type(arg) is str for arg in argv)
            and tuple(argv) in LINUX_COMMANDS)


def run_diagnostic(argv, cwd, timeout_seconds=10):
    if not allowed(argv):
        raise ValueError("Command is not allowed by the VPS diagnostic agent")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_SECONDS:
        raise ValueError("Invalid command timeout")
    if argv[0] in ("docker", "systemctl", "journalctl") and str(cwd) != "/opt/nexo-commander":
        raise ValueError("Host diagnostics require the default working directory")
    started = time.monotonic()
    completed = subprocess.run(
        argv, cwd=str(cwd), stdin=subprocess.DEVNULL, capture_output=True,
        text=True, errors="replace", timeout=timeout_seconds,
        env=SAFE_ENV, shell=False, check=False,
    )
    return {
        "exit_code": completed.returncode,
        "stdout": completed.stdout[:12000],
        "stderr": completed.stderr[:2000],
        "truncated": len(completed.stdout) > 12000 or len(completed.stderr) > 2000,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }
