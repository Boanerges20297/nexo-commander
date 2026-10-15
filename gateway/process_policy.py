"""Conservative execution policy until a privileged, resource-scoped broker exists.

Task grants do not by themselves make arbitrary shells safe. Programs capable
of indirect code execution and destructive operations are excluded.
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
})

def approved(argv):
    return (isinstance(argv, list) and all(isinstance(x, str) for x in argv)
            and tuple(argv) in READ_ONLY_COMMANDS)
