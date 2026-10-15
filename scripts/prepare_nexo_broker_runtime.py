#!/usr/bin/env python3
"""One-time local owner preparation for NEXO signature-only broker.

MUST be run at the authorized VPS console. Pins the previously registered
owner WebAuthn PUBLIC key after interactive fingerprint confirmation,
prepares strictly scoped root-owned state/socket directories and a nonsecret
UID/GID config. Does not start or restart any service/container.
"""
import grp
import os
from pathlib import Path
import pwd
import stat
import sys

from pin_nexo_owner_passkey import pin

STATE=Path("/var/lib/nexo-maintenance")
RUNTIME=Path("/run/nexo-maintenance")
ENV_FILE=Path("/etc/nexo/nexo-maintenance.env")


def protect_dir(path, uid, gid, mode):
    if path.is_symlink():
        raise RuntimeError("Refusing symlinked protected broker directory")
    if path.exists():
        info=path.stat()
        if not path.is_dir() or info.st_uid!=uid or info.st_gid!=gid:
            raise RuntimeError("Unexpected existing protected broker directory")
        if stat.S_IMODE(info.st_mode)!=mode:
            raise RuntimeError("Unexpected existing broker directory permissions")
        return
    path.mkdir(mode=mode)
    os.chown(path,uid,gid)
    os.chmod(path,mode)


def prepare():
    if os.geteuid()!=0:
        raise PermissionError("Run only from the root VPS console")
    account=pwd.getpwnam("nexo-agent")
    docker=grp.getgrnam("docker")
    if account.pw_uid==0 or account.pw_gid==docker.gr_gid or (
            "nexo-agent" in docker.gr_mem):
        raise RuntimeError("Agent must not have Docker privileges")
    if ENV_FILE.exists() or ENV_FILE.is_symlink():
        raise FileExistsError("Existing broker environment needs review")
    # Validate root-owned base directories before anything is written.
    for root in (STATE.parent,RUNTIME.parent,ENV_FILE.parent):
        info=root.stat()
        if root.is_symlink() or info.st_uid!=0 or info.st_mode & 0o022:
            raise PermissionError("Protected broker parent unavailable")
    # Owner explicitly confirms the public-key fingerprint, never a password.
    pin()
    protect_dir(STATE,0,0,0o700)
    protect_dir(RUNTIME,0,account.pw_gid,0o750)
    data=("NEXO_AGENT_UID="+str(account.pw_uid)+"\n"+
          "NEXO_AGENT_GID="+str(account.pw_gid)+"\n").encode("ascii")
    fd=os.open(ENV_FILE,os.O_WRONLY|os.O_CREAT|os.O_EXCL|
               getattr(os,"O_NOFOLLOW",0),0o600)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(ENV_FILE,0o600)
    except BaseException:
        ENV_FILE.unlink(missing_ok=True)
        raise
    print("Broker trust and directories prepared with owner confirmation.")
    print("NO service was enabled; privileged execution remains BLOCKED.")
    print("The existing NEXO gateway and agent were not touched.")


if __name__=="__main__":
    if len(sys.argv)!=1:
        raise SystemExit("Usage: sudo python3 prepare_nexo_broker_runtime.py")
    prepare()
