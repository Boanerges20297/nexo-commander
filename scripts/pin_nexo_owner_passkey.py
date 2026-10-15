#!/usr/bin/env python3
"""One-time owner passkey trust pin for the independent NEXO broker.

Run ONLY at the owner's VPS console. Reads the previously authenticated,
active public credential from the Gateway SQLite store in read-only mode,
asks the owner to approve its public-key fingerprint, then writes it once
to root-owned /etc/nexo/owner-passkey.json. Never obtains the private key.
Does NOT install/start services, execute commands or grant privileges.
"""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

from nexo_owner_proof import (
    ORIGIN, RP_ID, PINNED_KEY, decode64, encode64,
)

DEFAULT_GATEWAY_DB = Path(
    "/var/lib/docker/volumes/nexo-gateway_nexo_devices_state/_data/devices.sqlite3"
)


def pin(*, gateway_db=DEFAULT_GATEWAY_DB, target=PINNED_KEY):
    if os.geteuid() != 0:
        raise PermissionError("This operation requires the owner's root console")
    gateway_db, target = Path(gateway_db), Path(target)
    if not gateway_db.is_file() or gateway_db.is_symlink():
        raise FileNotFoundError("Gateway database unavailable or symlinked")
    if target.exists() or target.is_symlink():
        raise FileExistsError("Owner passkey has already been pinned; no overwrite")
    parent = target.parent
    if (not parent.is_dir() or parent.is_symlink()
            or parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022):
        raise PermissionError("Protected /etc/nexo directory required")

    # URI is local to this root-only console step; open read-only.
    uri = gateway_db.resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as db:
        row = db.execute("""SELECT credential_id,public_key
            FROM nexo_passkey_credentials WHERE revoked=0""").fetchall()
    if len(row) != 1:
        raise RuntimeError("Expected exactly one active owner credential")
    cid64, pub = row[0]
    if not isinstance(pub, bytes):
        raise ValueError("Owner COSE public key must be binary")
    cid = decode64(cid64, maximum=250)
    if not 12 <= len(cid) <= 250 or not 32 <= len(pub) <= 2048:
        raise ValueError("Invalid owner public credential")
    digest = hashlib.sha256(cid + b"\0" + pub).hexdigest()
    print("NEXO independent maintenance trust (public key only)")
    print("Origin:", ORIGIN)
    print("RP ID:", RP_ID)
    print("Public-key fingerprint (SHA-256):", digest)
    print("This does NOT authorize any action; it only pins trust.")
    if input("Type PIN " + digest[:12] + " to confirm: ").strip() != (
            "PIN " + digest[:12]):
        raise RuntimeError("Owner denied trust provisioning")
    data = {
        "version": 1,
        "origin": ORIGIN,
        "rp_id": RP_ID,
        "credential_id": cid64,
        "credential_public_key": encode64(pub),
        "sha256": digest,
    }
    raw = (json.dumps(data, sort_keys=True, separators=(",", ":")) +
           "\n").encode("ascii")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
        os.chown(target, 0, 0)
        os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    print("Owner credential pinned locally; no broker has been activated.")
    return digest


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("Usage: sudo python3 pin_nexo_owner_passkey.py")
    pin()
