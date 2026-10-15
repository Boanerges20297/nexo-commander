# NEXO approval deployment checkpoint — 2026-10-15

## Production status (confirmed)
- VPS bta: Gateway 0.5.0 and agent-hub are **healthy** after rebuild and recreate.
- Linux agent is running from `/opt/nexo-releases/approval-20261015/scripts/nexo_linux_agent.py` under the existing hardened systemd service.
- Owner-only workspace: `/var/lib/nexo/workspace`, mode 0700. Systemd `ReadWritePaths` is scoped to this path.
- OAuth endpoint, WireGuard agent endpoint and ChatGPT NEXO ping remain functional.
- Live smoke: `write_file("workspace/should-not-create.txt")` without an owner-approved task returns `No unique active owner-approved task`. Workspace remains empty.
- 24 isolated Python tests passed on VPS, including authorization scope/revocation, token-free active task resolution, queue behavior, Linux workspace read/write/patch and backups.
- Original VPS git checkout in `/opt/nexo-commander` remains untouched and divergent from GitHub.
- Old Gateway image rebuilt from its original production source and retained as `nexo-gateway:rollback-20261015`.
- The separate running `neuro-diagnosis-app` container was already restarting before this deployment; it is not part of NEXO changes.

## Owner approval workflow
Run on an interactive VPS console (the command intentionally cannot be invoked as an MCP approval tool):

```bash
sudo nexo-approve issue --device bta --task teste-escrita --ops write_text,patch_text --minutes 15
```
Review the printed device/task/operations and type `APPROVE`. An active grant is stored in Gateway SQLite; **no token must be sent in chat**. The currently installed MCP connector can use this grant, including its pre-existing `write_file` and `patch_file` schemas.

To revoke immediately:
```bash
sudo nexo-approve revoke-task --device bta --task teste-escrita
```
Type `REVOKE`. Grants also expire automatically.

## Important boundaries and remaining work
- Do not interpret an approved implementation plan as authorization for a destructive operation.
- Production end-to-end **approved write and revoke** still requires a real task grant issued by the owner; only rejection without owner approval was smoke-tested live.
- Destructive approvals are modeled as separate, expiring, one-use grants, but no destructive action endpoints were enabled or tested.
- Generic remote process execution is additionally blocked by a conservative Gateway command classifier (no arbitrary shells, interpreters, Docker removals or restarts). **Full DC Remote parity (Docker and arbitrary host operations) is NOT implemented**; it needs a resource-scoped privileged broker and separate destructive confirmations. An unrestricted root shell would bypass the proposed independent critical-action gate and must not be presented as compliant.
- Installed ChatGPT connector currently advertises 6 tools; Gateway defines additional `search_files` and `run_process`, which may require connector schema refresh/reconnection.
- The active Gateway image includes `gateway/process_policy.py`. The agent reports `linux-0.4.1` for compatibility with the present Gateway; a capability/version bump can follow schema refresh.

## Rollback
- Restore original systemd agent by removing only the NEXO release drop-in `/etc/systemd/system/nexo-linux-agent.service.d/10-approval-release.conf`, reloading systemd and restarting `nexo-linux-agent.service`.
- Restore previous Gateway from the rollback image and the original four Compose files, preserving named OAuth and device-state volumes.
- Do not delete the release folder, workspace, OAuth secret, WireGuard network or any unrelated Docker volume in rollback.
