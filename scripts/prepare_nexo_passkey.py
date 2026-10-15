#!/usr/bin/env python3
"""Generate the NEXO passkey enrollment bootstrap *on the VPS console*.

Raw token is printed exactly once. Only its SHA-256 is stored on disk.
This tool NEVER enables the feature or touches running services/containers.

sudo python3 scripts/prepare_nexo_passkey.py
"""
import hashlib
import os
from pathlib import Path
import secrets
import stat

DEFAULT_FILE=Path("/etc/nexo/nexo-passkey.env")


def prepare(destination=DEFAULT_FILE):
    destination=Path(destination)
    if os.geteuid()!=0:
        raise PermissionError("Run as root locally on the VPS console")
    parent=destination.parent
    if (not parent.is_dir() or parent.is_symlink()
            or parent.stat().st_uid!=0 or parent.stat().st_mode & 0o022):
        raise PermissionError("Bootstrap directory must be root-owned and not writable by other users")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Bootstrap hash already exists: do not overwrite; inspect recovery policy")
    token=secrets.token_urlsafe(32)
    digest=hashlib.sha256(token.encode("ascii")).hexdigest()
    flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY
    flags |= getattr(os,"O_NOFOLLOW",0)
    fd=os.open(str(destination),flags,0o600)
    try:
        with os.fdopen(fd,"w",encoding="ascii") as stream:
            stream.write("NEXO_PASSKEY_BOOTSTRAP_SHA256="+digest+"\n")
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    os.chmod(destination,stat.S_IRUSR|stat.S_IWUSR)
    print("NEXO initial passkey bootstrap token (DISPLAYED ONCE):")
    print(token)
    print()
    print("Save the token privately and paste it only into")
    print("https://nexo.neuro-diagnosis.tech/approve/passkeys")
    print("Never send it through chat, screenshots, logs, email or GitHub.")
    print("Hash stored at",destination)
    print("No service was started or restarted.")
    return digest


if __name__=="__main__":
    prepare()
