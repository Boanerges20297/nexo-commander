"""Persisted, credential-hashed inventory for the owner-only NEXO agents.

This module does not support executing commands or reading remote files.
"""
import hashlib
import hmac
import os
import sqlite3
import time
from pathlib import Path

DB = Path(os.environ.get("NEXO_DEVICES_DB", "/data/devices.sqlite3"))

def connection():
    if not DB.parent.is_dir():
        raise RuntimeError("NEXO device state volume not mounted")
    conn = sqlite3.connect(str(DB), timeout=5, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("""CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT PRIMARY KEY,
        hostname TEXT NOT NULL,
        platform TEXT NOT NULL,
        secret_hash TEXT NOT NULL,
        enrolled_at INTEGER NOT NULL,
        last_seen INTEGER,
        revoked INTEGER NOT NULL DEFAULT 0,
        agent_version TEXT
    )""")
    return conn

def token_hash(secret: str) -> str:
    return hashlib.sha256(("nexo-agent-v1:" + secret).encode("utf-8")).hexdigest()

def enroll_once(device_id: str, hostname: str, platform: str, secret: str) -> bool:
    conn = connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        # One permitted device in stage 1. Future machines need explicit owner approval.
        if conn.execute("SELECT count(*) FROM devices").fetchone()[0] != 0:
            conn.execute("ROLLBACK")
            return False
        conn.execute(
            "INSERT INTO devices(device_id,hostname,platform,secret_hash,enrolled_at) VALUES(?,?,?,?,?)",
            (device_id, hostname, platform, token_hash(secret), int(time.time())),
        )
        conn.execute("COMMIT")
        return True
    finally:
        conn.close()

def heartbeat(device_id: str, secret: str, version: str) -> bool:
    conn = connection()
    try:
        row = conn.execute(
            "SELECT secret_hash,revoked FROM devices WHERE device_id=?", (device_id,)
        ).fetchone()
        if row is None or row[1] or not hmac.compare_digest(token_hash(secret), row[0]):
            return False
        conn.execute(
            "UPDATE devices SET last_seen=?,agent_version=? WHERE device_id=? AND revoked=0",
            (int(time.time()), version[:30], device_id),
        )
        return True
    finally:
        conn.close()

def list_devices():
    if not DB.is_file():
        return []
    conn = connection()
    try:
        rows = conn.execute(
            "SELECT device_id,hostname,platform,enrolled_at,last_seen,revoked,agent_version FROM devices ORDER BY enrolled_at"
        ).fetchall()
        now = int(time.time())
        return [{
            "id": r[0], "name": r[1], "platform": r[2],
            "enrolled_at": r[3], "last_seen": r[4],
            "status": "revoked" if r[5] else "online" if r[4] and now-r[4] <= 150 else "offline",
            "agent_version": r[6],
            "capabilities": (["heartbeat","list_files","read_file","write_file","patch_file","run_process","search_files"]
                             if r[6] and r[6].startswith(("0.4.1","linux-0.4.1"))
                             else ["heartbeat","list_files","read_file","write_file","patch_file","run_process"]
                             if r[6] and r[6].startswith("0.4.")
                             else ["heartbeat","list_files","read_file","write_file","patch_file"]
                             if r[6] and r[6].startswith("0.3.")
                             else ["heartbeat","list_files","read_file"]
                             if r[6] and r[6].startswith("0.2.") else ["heartbeat"])
        } for r in rows]
    finally:
        conn.close()