# NEXO task-approval deployment checkpoint — 2026-10-15

Status: GitHub implementation in progress; production NOT yet upgraded.

## Verified production facts
- VPS Linux systemd agent is running as root with ProtectSystem=strict.
- Agent version advertised: linux-0.4.1. Gateway: 0.5.0.
- Gateway and agent hub Docker containers were healthy at inspection.
- VPS /opt/nexo-commander checkout has local commits, no configured remote URL.
- Both HTTPS and SSH git ls-remote against the private repo were refused due to absent credentials.
- Never reset this checkout or recreate other stacks.

## Changes already committed on GitHub
- gateway/task_approvals.py: time-limited, task- and device-scoped, revocable grants, plus separate one-use critical grants.
- gateway/file_jobs.py: mutating jobs fail closed without approval; approval tokens removed from agent job payloads.
- gateway/server.py: mutating tools accept task_id and approval_token.
- gateway/Dockerfile: includes task_approvals.py.
- scripts/nexo_approve.py: interactive host-side owner console for issuing and revoking grants.
- scripts/nexo_linux_workspace.py: atomic compare-and-swap writes with two previous-version backups.
- scripts/nexo_linux_agent.py: explicit workspace/ path for Linux read/list/write/patch.
- deploy/nexo-linux-workspace.tmpfiles.conf and deploy/nexo-linux-workspace.service.conf: workspace preparation and systemd ReadWritePaths.
- Regression tests in tests/test_task_approvals.py, tests/test_queue_approvals.py, tests/test_linux_workspace.py and tests/test_linux_workspace_integration.py.

## Verification
- Independently executed tests with Git blob identical to gateway/task_approvals.py: passed scope, revocation, owner verification, and one-use destructive grants.
- Independently executed tests with Git blob identical to scripts/nexo_linux_workspace.py: passed writes, SHA checks, backups, traversal and symlink protection.
- Agent workspace integration smoke tests passed on a local reconstruction, NOT on VPS.
- Full repository suite, deployed Gateway and Linux agent end-to-end: NOT YET VERIFIED.

## Prerequisites before production activation
1. Configure authorized READ-ONLY GitHub repository access on VPS or another secure release delivery route. Do not publish repository or paste tokens into a chat.
2. Stage a fresh GitHub checkout alongside the divergent live checkout. Review differences before merging.
3. Run full unit suite and validate Compose using all existing production overlay files and secret mounts.
4. Install workspace tmpfiles and the systemd drop-in; inspect permissions.
5. Rebuild/recreate ONLY NEXO gateway and agent hub while retaining named state volumes, OAuth config, VPN and Traefik.
6. Update systemd agent from the staged build, restart ONLY nexo-linux-agent and verify heartbeat.
7. Use the owner-side CLI to issue a short-lived test task; run create/read/patch/check-backup/revoke tests through MCP.
8. Verify that unrelated Docker containers are unchanged.
9. Only then extend and approve full administrative shell and Docker controls; arbitrary root shell is not equivalent to a provably enforceable per-command destructive-action gate.

## Security reminder
An unconstrained root shell can bypass software approval checks on the same host.
Root-level administrative execution therefore needs an independent privilege boundary and owner approval path; do not present the current restricted run_process as full Desktop Commander parity.
