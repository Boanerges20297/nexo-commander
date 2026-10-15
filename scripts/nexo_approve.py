#!/usr/bin/env python3
"""Owner-side NEXO approval CLI. Run locally on the Gateway host, never as an MCP tool.

Examples:
  python3 scripts/nexo_approve.py issue --device DEVICE --task TASK --ops write_text,patch_text
  python3 scripts/nexo_approve.py revoke --token TOKEN

Keep the printed token private. It is not stored in plaintext.
"""
import argparse
import os
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
from task_approvals import issue, revoke, revoke_task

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
            row = db.execute("SELECT revoked FROM devices WHERE device_id=?",
                             (args.device,)).fetchone()
            if row is None or row[0]:
                parser.error("Unknown or revoked device")
            print("Device:", args.device)
            print("Task:", args.task)
            print("Operations:", ", ".join(operations))
            print("Duration:", args.minutes, "minutes")
            print("Destructive:", args.destructive)
            if input("Type APPROVE to grant: ") != "APPROVE":
                parser.error("Not approved")
            issue(db, owner_verified=True, device_id=args.device,
                          task_id=args.task, operations=operations,
                          ttl_seconds=args.minutes * 60,
                          destructive=args.destructive)
            print("Approved owner task:", args.task)
            print("MCP calls can now use this grant without exchanging a token.")
        elif args.command == "revoke-task":
            if input("Type REVOKE to cancel this task: ") != "REVOKE":
                parser.error("Not confirmed")
            print("Revoked:", revoke_task(db, device_id=args.device, task_id=args.task))
        else:
            print("Revoked:", bool(revoke(db, args.token)))

if __name__ == "__main__":
    main()
