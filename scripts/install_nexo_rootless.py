#!/usr/bin/env python3
"""Owner-console-only, transactional-style rootless NEXO migration.

Usage: sudo python3 /opt/nexo-releases/rootless-20261015/scripts/install_nexo_rootless.py --apply
       sudo python3 /opt/nexo-releases/rootless-20261015/scripts/install_nexo_rootless.py --rollback

No action through the MCP connector; requires a human at the VPS console.
Existing gateway, agent-hub, Docker workloads, volumes, and WireGuard peers
are never changed by this installer.
"""
import grp
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import time

RELEASE=Path("/opt/nexo-releases/rootless-20261015")
VARLIB=Path("/var/lib/nexo")
WORKSPACE=VARLIB/"workspace"
BACKUP=Path("/root/nexo-varlib-pre-rootless-20261015")
OBSERVER_UNIT=Path("/etc/systemd/system/nexo-readonly-observer.service")
ROOTLESS_DROPIN=Path("/etc/systemd/system/nexo-linux-agent.service.d/30-rootless-20261015.conf")
IDENTITY="nexo-agent"


def run(*argv, check=True):
    return subprocess.run(argv, check=check, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=25)


def systemctl(*argv):
    result=run("/usr/bin/systemctl",*argv)
    return result.stdout.strip()


def require_root_and_sources():
    if os.geteuid()!=0:
        raise RuntimeError("Run only as root from the VPS console")
    sources=(RELEASE/"scripts/nexo_linux_agent.py",
             RELEASE/"scripts/nexo_linux_diagnostics.py",
             RELEASE/"scripts/nexo_readonly_broker.py",
             RELEASE/"systemd/nexo-agent-rootless.conf",
             RELEASE/"systemd/nexo-readonly-observer.service")
    for file in sources:
        if not file.is_file() or file.is_symlink():
            raise RuntimeError("Missing or unsafe release file: "+str(file))
    if not VARLIB.is_dir() or not WORKSPACE.is_dir():
        raise RuntimeError("Missing NEXO workspace")
    if RELEASE.is_symlink() or RELEASE.stat().st_uid != 0:
        raise RuntimeError("Release must be a root-owned regular directory")


def no_links(path):
    if path.is_symlink():
        raise RuntimeError("Symlink in protected state: "+str(path))
    for current,dirs,files in os.walk(path,followlinks=False):
        for name in dirs+files:
            candidate=Path(current)/name
            if candidate.is_symlink():
                raise RuntimeError("Symlink in protected state: "+str(candidate))


def chown_state(uid,gid):
    no_links(VARLIB)
    for current,dirs,files in os.walk(VARLIB,followlinks=False):
        os.chown(current,uid,gid)
        for name in files:
            os.chown(Path(current)/name,uid,gid)


def install_file(source,destination):
    if destination.exists() or destination.is_symlink():
        raise RuntimeError("Refusing to replace existing unit: "+str(destination))
    source_data=source.read_bytes()
    with destination.open("xb") as file:
        file.write(source_data)
    os.chown(destination,0,0)
    os.chmod(destination,0o644)


def ensure_service_user():
    try:
        entry=pwd.getpwnam(IDENTITY)
    except KeyError:
        run("/usr/sbin/useradd","--system","--user-group","--no-create-home",
            "--home-dir","/nonexistent","--shell","/usr/sbin/nologin",IDENTITY)
        entry=pwd.getpwnam(IDENTITY)
        print("Created isolated identity:",IDENTITY,flush=True)
    docker_gid=grp.getgrnam("docker").gr_gid
    if entry.pw_gid==docker_gid or IDENTITY in grp.getgrnam("docker").gr_mem:
        raise RuntimeError("Service account must NOT be in docker group")
    if entry.pw_uid==0:
        raise RuntimeError("Rootless identity is root")
    return entry


def wait_observer_ready():
    """Type=simple reports started before Python has bound its Unix socket."""
    endpoint=Path("/run/nexo-observer/observer.sock")
    deadline=time.monotonic()+12
    while time.monotonic()<deadline:
        if endpoint.is_socket():
            # The listener may be bound just before listen() runs.
            time.sleep(0.25)
            return
        time.sleep(0.2)
    unit=run("/usr/bin/systemctl","status","nexo-readonly-observer.service",
             "--no-pager","--full",check=False)
    raise RuntimeError("Observer did not create its Unix socket within 12 seconds. "+
                       repr((unit.stdout+unit.stderr)[-1400:]))


def probe_observer():
    code=("import sys,json;from pathlib import Path;"
          "sys.path.insert(0,'/opt/nexo-releases/rootless-20261015/scripts');"
          "from nexo_linux_diagnostics import run_diagnostic;"
          "r=run_diagnostic(['docker','ps','--filter','name=nexo',"
          "'--format','{{.Names}} {{.Status}}'],"
          "Path('/opt/nexo-commander'),8);"
          "print(json.dumps(r,ensure_ascii=True));"
          "sys.exit(0 if r.get('exit_code')==0 and not r.get('error') else 4)")
    out=run("/usr/sbin/runuser","-u",IDENTITY,"--",
            "/usr/bin/python3","-c",code,check=False)
    if out.returncode:
        # Never lose observer diagnostic details behind CalledProcessError.
        raise RuntimeError(
            "Observer probe failed (code="+str(out.returncode)+"). "
            "stdout="+repr(out.stdout[-1200:])+" stderr="+repr(out.stderr[-1200:]))
    import json
    try:
        result=json.loads(out.stdout.strip())
    except (ValueError,TypeError) as exc:
        raise RuntimeError("Observer sent malformed diagnostic reply") from exc
    if not isinstance(result,dict) or result.get("exit_code")!=0 or (
            "nexo" not in result.get("stdout","")):
        raise RuntimeError("Observer query incomplete: "+
                           repr({k:result.get(k) for k in ("exit_code","error","stderr")}))
    print("Observer probe OK (read-only Docker listing)",flush=True)


def check():
    account=pwd.getpwnam(IDENTITY)
    if account.pw_uid==0:
        raise RuntimeError("Agent identity is root")
    if systemctl("is-active","nexo-readonly-observer.service")!="active":
        raise RuntimeError("Observer not active")
    if systemctl("is-active","nexo-linux-agent.service")!="active":
        raise RuntimeError("Agent not active")
    user=systemctl("show","-p","User","--value","nexo-linux-agent.service")
    if user!=IDENTITY:
        raise RuntimeError("Agent is not running as dedicated user: "+user)
    # Verify the process identity, not only a declarative systemd setting.
    pid_text=systemctl("show","-p","MainPID","--value","nexo-linux-agent.service")
    if not pid_text.isdecimal() or int(pid_text)<=1:
        raise RuntimeError("Agent has no live process")
    try:
        status=Path("/proc")/pid_text/"status"
        uid_line=next(line for line in status.read_text().splitlines()
                      if line.startswith("Uid:"))
        live_uid=int(uid_line.split()[1])
    except (OSError, StopIteration, ValueError) as exc:
        raise RuntimeError("Unable to verify live agent UID") from exc
    if live_uid!=account.pw_uid:
        raise RuntimeError("Live agent still has elevated privileges")
    start=systemctl("show","-p","ExecStart","--value","nexo-linux-agent.service")
    if str(RELEASE/"scripts/nexo_linux_agent.py") not in start:
        raise RuntimeError("Wrong agent executable")
    protected=run("/usr/sbin/runuser","-u",IDENTITY,"--",
                  "/usr/bin/test","-r","/etc/nexo/linux-agent.json",check=False)
    if protected.returncode==0:
        raise RuntimeError("Root-owned original agent secret is exposed")
    writable=run("/usr/sbin/runuser","-u",IDENTITY,"--",
                 "/usr/bin/test","-w",str(WORKSPACE),check=False)
    if writable.returncode!=0:
        raise RuntimeError("Workspace not writable by dedicated service")
    sock=Path("/run/nexo-observer/observer.sock")
    if not sock.is_socket():
        raise RuntimeError("Observer socket absent")
    wait_observer_ready()
    probe_observer()
    print("ROOTLESS VERIFIED: UID",account.pw_uid,"no Docker group; credentials protected",flush=True)


def rollback():
    print("Rollback: returning the NEXO Linux agent to the previous root service",flush=True)
    ROOTLESS_DROPIN.unlink(missing_ok=True)
    try:
        systemctl("disable","--now","nexo-readonly-observer.service")
    except subprocess.CalledProcessError:
        pass
    OBSERVER_UNIT.unlink(missing_ok=True)
    if VARLIB.exists():
        chown_state(0,0)
    systemctl("daemon-reload")
    systemctl("restart","nexo-linux-agent.service")
    if systemctl("is-active","nexo-linux-agent.service")!="active":
        raise RuntimeError("Rollback requires manual service inspection")
    print("Rollback complete; prior workspace contents preserved",flush=True)


def apply():
    if ROOTLESS_DROPIN.exists() or OBSERVER_UNIT.exists():
        raise RuntimeError("Rootless units already exist; inspect before applying")
    no_links(VARLIB)
    backup_path=BACKUP
    if BACKUP.exists() or BACKUP.is_symlink():
        if (BACKUP.is_symlink() or not BACKUP.is_dir()
                or BACKUP.stat().st_uid!=0 or (BACKUP.stat().st_mode & 0o077)):
            raise RuntimeError("Existing backup is not protected as root-only")
        # A failed attempt left an immutable original backup. Keep it and
        # capture the current state separately rather than overwriting it.
        backup_path=Path(str(BACKUP)+"-retry")
        if backup_path.exists() or backup_path.is_symlink():
            raise RuntimeError("Retry backup already exists. Inspect before another attempt.")
    service=ensure_service_user()
    print("Backing up owner-only NEXO state at "+str(backup_path),flush=True)
    shutil.copytree(VARLIB,backup_path,copy_function=shutil.copy2,
                    symlinks=False)
    os.chmod(backup_path,0o700)
    # Start only the read-only broker first, with the original agent untouched.
    install_file(RELEASE/"systemd/nexo-readonly-observer.service",OBSERVER_UNIT)
    try:
        systemctl("daemon-reload")
        systemctl("enable","--now","nexo-readonly-observer.service")
        wait_observer_ready()
        probe_observer()
        chown_state(service.pw_uid,service.pw_gid)
        install_file(RELEASE/"systemd/nexo-agent-rootless.conf",ROOTLESS_DROPIN)
        systemctl("daemon-reload")
        systemctl("restart","nexo-linux-agent.service")
        time.sleep(4)
        check()
    except Exception:
        print("Rootless validation FAILED. Starting automatic rollback.",flush=True)
        rollback()
        raise
    print("ROOTLESS DEPLOYED; previous release and root-only backup retained",flush=True)


def main():
    require_root_and_sources()
    if len(sys.argv)!=2 or sys.argv[1] not in ("--apply","--rollback","--check"):
        raise SystemExit("Usage: --apply | --check | --rollback")
    if sys.argv[1]=="--check":
        check()
        return
    if sys.argv[1]=="--apply":
        print("NEXO rootless migration; only the NEXO Linux systemd service will restart.")
        if input("Type NEXO ROOTLESS to continue: ").strip()!="NEXO ROOTLESS":
            raise SystemExit("Cancelled")
        apply()
    else:
        if input("Type NEXO ROLLBACK to continue: ").strip()!="NEXO ROLLBACK":
            raise SystemExit("Cancelled")
        rollback()


if __name__=="__main__":
    main()
