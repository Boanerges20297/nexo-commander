#!/usr/bin/env python3
"""Owner-only interactive task approval CLI (not exposed as an MCP tool)."""
import argparse
import os
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
from task_approvals import issue, revoke, revoke_task

def resolve_device(db, identifier):
    rows = db.execute("SELECT device_id,revoked FROM devices WHERE device_id=? OR hostname=?",
                      (identifier, identifier)).fetchall()
    if len(rows) != 1 or rows[0][1]:
        raise ValueError("Unknown, revoked or ambiguous device")
    return rows[0][0]

def main():
    parser = argparse.ArgumentParser(description="Local owner-only task approvals")
    commands = parser.add_subparsers(dest="command", required=True)
    grant = commands.add_parser("issue")
    grant.add_argument("--device", required=True)
    grant.add_argument("--task", required=True)
    grant.add_argument("--ops", required=True)
    grant.add_argument("--minutes", type=int, default=15)
    grant.add_argument("--destructive", action="store_true")
    revoke_by_task = commands.add_parser("revoke-task")
    revoke_by_task.add_argument("--device", required=True)
    revoke_by_task.add_argument("--task", required=True)
    remove = commands.add_parser("revoke")
    remove.add_argument("--token", required=True)
    args = parser.parse_args()
    db_path = Path(os.environ.get("NEXO_DEVICES_DB", "/data/devices.sqlite3"))
    if not db_path.is_file():
        parser.error("Gateway database not found")
    # An interactive host console is required: no automated or MCP invocation.
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        parser.error("An interactive owner console is required")
    with sqlite3.connect(str(db_path), isolation_level=None) as db:
        if args.command == "issue":
            operations = [part.strip() for part in args.ops.split(",")]
            try:
                device_id = resolve_device(db, args.device)
            except ValueError as exc:
                parser.error(str(exc))
            print("Device:", args.device, "("+device_id+")")
            print("Task:", args.task)
            print("Operations:", ", ".join(operations))
            print("Duration:", args.minutes, "minutes")
            print("Destructive:", args.destructive)
            if input("Type APPROVE to grant: ") != "APPROVE":
                parser.error("Not approved")
            issue(db, owner_verified=True, device_id=device_id,
                          task_id=args.task, operations=operations,
                          ttl_seconds=args.minutes * 60,
                          destructive=args.destructive)
            print("Approved owner task:", args.task)
            print("MCP calls can now use this grant without exchanging a token.")
        elif args.command == "revoke-task":
            if input("Type REVOKE to cancel this task: ") != "REVOKE":
                parser.error("Not confirmed")
            try:
                device_id = resolve_device(db, args.device)
            except ValueError as exc:
                parser.error(str(exc))
            print("Revoked:", revoke_task(db, device_id=device_id, task_id=args.task))
        else:
            print("Revoked:", bool(revoke(db, args.token)))

if __name__ == "__main__":
    main()
