"""Fixed diagnostic vocabulary and single-project Django test allowlist.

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


# Django tests run LOCAL PROJECT PYTHON CODE with the Windows user's rights.
# They are not read-only diagnostics and NEVER qualify for Linux privileges.
# The Windows agent additionally requires an owner's temporary local
# 'nexo control on' grant. This is NOT an OS sandbox.
import re

_DJANGO_TEST_LABEL = re.compile(r"tests\\.test_[A-Za-z0-9_]{1,80}\\Z")
_DJANGO_TEST_PROJECT = "somos-o-enigma-web"
_DJANGO_TEST_FLAGS = ("--settings=config.settings.test", "--noinput")


def approved_windows_django_test(argv, workdir, platform):
    """Exactly one Django test module using isolated SQLite test settings.

    Explicitly refuses full suites, bare manage.py, production settings,
    arbitrary Python -c, other projects or argument injection. It does NOT
    guarantee that developer-written tests have no external side effects.
    """
    if str(platform).casefold() != "windows":
        return False
    if workdir != _DJANGO_TEST_PROJECT:
        return False
    if (not isinstance(argv, list) or len(argv) != 6
            or not all(isinstance(a, str) for a in argv)):
        return False
    executable, script, action, label, *flags = argv
    return (executable.lower() in ("python", "python.exe")
            and script == "manage.py"
            and action == "test"
            and bool(_DJANGO_TEST_LABEL.fullmatch(label))
            and tuple(flags) == _DJANGO_TEST_FLAGS)
