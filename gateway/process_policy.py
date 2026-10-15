"""Fixed read-only command vocabulary for NEXO one-command approvals.

This is NOT an arbitrary remote shell or a guarantee of OS-level isolation.
Each argv tuple must match exactly, including flag spellings and ordering.
Do not add a command with script/plugins/output-file evaluation capabilities.
"""
READ_ONLY_COMMANDS = frozenset({
    ("uname", "-a"), ("uname", "-s"), ("uname", "-r"),
    ("python3", "--version"), ("python", "--version"),
    ("python", "-V"), ("python3", "-V"),
    ("git", "status"), ("git", "status", "--short"),
    ("git", "rev-parse", "--show-toplevel"),
    ("git", "branch", "--show-current"),
    ("docker", "ps"), ("docker", "ps", "-a"),
    ("docker", "version"), ("docker", "images"),
    # Narrow host diagnostics: read ONLY the NEXO Linux agent service.
    ("systemctl", "is-active", "nexo-linux-agent.service"),
    ("systemctl", "is-enabled", "nexo-linux-agent.service"),
    ("journalctl", "--unit=nexo-linux-agent.service", "--lines=20",
     "--no-pager", "--output=cat"),
    # Docker inventory: fixed format and fixed NEXO-only filter.
    ("docker", "ps", "--filter", "name=nexo", "--format",
     "{{.Names}} {{.Status}}"),
})

LINUX_ONLY = frozenset({
    command for command in READ_ONLY_COMMANDS
    if command[0] in ("systemctl", "journalctl", "uname")
})


def approved(argv, platform=None):
    if (not isinstance(argv, list)
            or not all(isinstance(value, str) for value in argv)
            or tuple(argv) not in READ_ONLY_COMMANDS):
        return False
    if platform and str(platform).lower() not in ("linux",):
        return tuple(argv) not in LINUX_ONLY
    return True
