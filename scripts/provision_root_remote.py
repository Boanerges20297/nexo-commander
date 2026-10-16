#!/usr/bin/env python3
"""One-time owner-root provisioning for a distinct, passwordless NEXO device.

Only a host root administrator may enroll the separate Remote identity. The
64-hex agent credential is never printed or passed through ChatGPT.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time
import uuid
import hashlib

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--db",required=True)
    parser.add_argument("--config",default="/etc/nexo/root-remote.json")
    args=parser.parse_args()
    if os.geteuid()!=0:raise SystemExit("Root console required")
    config=Path(args.config)
    dbpath=Path(args.db)
    if config.exists():raise SystemExit("Existing root identity preserved; refusing to replace")
    if not dbpath.is_file():raise SystemExit("Existing NEXO device registry not found")
    if config.parent.is_symlink():raise SystemExit("Unsafe config directory")
    config.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    token=secrets.token_hex(32)
    device_id=str(uuid.uuid4())
    payload=json.dumps({"device_id":device_id,"secret":token})
    tmp=config.with_name(config.name+".pending")
    fd=os.open(str(tmp),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,"w") as out:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
        with sqlite3.connect(dbpath,timeout=8,isolation_level=None) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO devices
               (device_id,hostname,platform,secret_hash,enrolled_at,revoked)
               VALUES(?,?,?,?,?,0)""",
               (device_id,"bta-root-owner","linux",
                hashlib.sha256(("nexo-agent-v1:"+token).encode()).hexdigest(),
                int(time.time())))
            db.execute("COMMIT")
        os.replace(tmp,config)
        os.chmod(config,0o600)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    print("ROOT_DEVICE_ID="+device_id)
    print("Credential safely enrolled; secret stored only in protected root config.")

if __name__=="__main__":
    main()
