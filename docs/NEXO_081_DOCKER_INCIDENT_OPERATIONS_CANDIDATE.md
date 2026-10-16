# NEXO 0.8.1 — Docker incident operations (candidate, NOT deployed)

## Motivation

2026-10-16: the VPS remained reachable via the NEXO Gateway, but the
root interactive terminal was blocked by the ChatGPT client even after
successful owner WebAuthn approvals. The incident required read-only
`docker inspect`, health/status, network inspection and ultimately recovery
of a broken localhost API ingress. The root terminal is not a dependable
administrative API.

## New owner-authenticated MCP tools

* `docker_diagnostics(kind, target)` — `containers`, `container`,
  `network`, `logs`. Runs on the enrolled, resident Linux root agent
  using FIXED docker argv and bounded output. No shell and no WebAuthn lease.
* `request_docker_operation(kind, target, network)` — only
  `container.start`, `container.restart`, `network.connect`.
  First call requires a **fresh root WebAuthn passkey** (without opening a
  shell). After biometric confirmation, the next call queues **one exact
  owner approval**, executing nothing. Only after independent approval at
  the existing `/approve` website may the identical call execute once.
  Action and target are bound to the current agent instance.
  **No stop, delete, volume manipulation, compose, firewall or reboot.**
* `root_authorization_status()` — passive `not_configured`,
  `agent_offline`, `passkey_required`, `awaiting_passkey`, `authorized`,
  `expired` or `revoked`. Does not open a shell or mint a lease.

The resident root agent revalidates the fixed-schema job. Only the designated,
enrolled Linux root identity can claim a broker job. Read-only `docker_query`
may run without a root-shell lease; `docker_mutate` requires a live root WebAuthn
lease **both at enqueue and claim**. The existing general root terminal is
unchanged and still requires WebAuthn. The owner approval
portal, grant database, instance binding, one-time grant consumption and
hash-linked audit are reused, not bypassed.

## Scope and known limitations

* An owner authenticated via MCP may request read-only diagnostics; they do
  not require an additional passkey. Critical Docker changes require a fresh WebAuthn root lease **and** a
  separate exact, single-use approval at the authenticated owner portal.
* Docker logs may contain application data. The output is bounded and common
  token/password fields and bearer strings are redacted. Do not use this
  facility for unrestricted secret-bearing dumps.
* A 502 caused by an incorrectly published host port cannot necessarily be
  fixed by simply reconnecting a Docker network. Repairing a Compose
  `HostIp` binding and restoring the canonical release configuration remains
  a separate operation; do not repeatedly restart a healthy backend.
* This milestone intentionally does not support arbitrary privileged shell
  access or transient systemd proxy creation. Those need separate privileged
  broker design/security review if required.
* The root agent and Gateway **must** be deployed together. An old resident
  agent cannot handle `docker_query` or `docker_mutate`. No automatic production deploy.

## Validation before any merge/deploy

1. Work from current remote `main`; preserve STI working changes separately.
2. On STI after it reconnects, run
   `python -m unittest discover -s tests -p test_docker_tasks.py -v`.
3. Run existing terminal, root authorization, portal, approval and audit
   regression tests on supported environments. Verify no root shell starts
   when WebAuthn is absent, while constrained Docker diagnostics work.
4. In a staging Docker environment only, verify container inventory,
   health/ports, network inspection, bounded redacted logs, owner approval,
   one-use action, expiry, revocation, agent restart binding and refused
   destructive commands.
5. Review approval UX (the exact operation, target and network must be clear).
6. Deploy through the NEXO official controlled release path, with validated
   rollback to previous Gateway/agent binaries. Never overwrite Git remote
   `main` from local STI/VPS files.
7. Refresh/reconnect the NEXO MCP integration after Gateway deployment so the
   three new tools are discoverable by the ChatGPT client. Confirm no root
   terminal call is needed for Docker diagnostics.
8. Confirm Somos o Enigma API and public health remain HTTP 200 before and
   after rollout. Production ingress currently relies on a TEMPORARY
   loopback-only socket proxy, which must be made durable by its own
   separately-reviewed release. Do not reboot before addressing it.

## Confirmed isolated validation (2026-10-16)

* 48/48 Python tests passed in a nonprivileged temporary workspace, including
  12 tests for the new broker and 36 existing regression tests.
* The checkout was assembled using source files verified against GitHub blob
  hashes. The Starlette response classes were minimally stubbed for pure
  unit tests because the host Python has no installed Gateway dependencies.
* Agent-to-broker-to-Docker mocked subprocess dispatch verified; no live
  privileged Docker mutation was performed.
* Full Gateway image build and real owner portal/WebAuthn integration in
  isolated staging remain required before production release.
* The gateway image Dockerfile now explicitly copies `gateway/docker_tasks.py`.

## STI recovery and resilience

The new broker supports **fixed-scope** `docker_diagnostics(kind="sti-vpn")`
without opening a root terminal. It executes only the already-reviewed
`scripts/nexo_peer_access.py check`, which inspects the independent
`NEXO-STI01` WireGuard peer and the owner's mirrored ACL/NAT rules.

`request_docker_operation(kind="sti-vpn.reconcile", target="")` requires
the two original security gates (current owner WebAuthn root lease plus
independent one-time approval), then executes only
`scripts/nexo_peer_access.py apply`. It does **not** edit VPN client
identities, private keys, general firewall policy or other peers. Refuse
all target/network arguments for these two fixed-scope operations.

Windows NEXO Remote now writes an atomic non-secret `remote.health.json`
heartbeat marker after successful Gateway round trips, every ~15 seconds.
The Windows `NEXORemoteWatchdog` scheduled task checks every minute,
with the same non-elevated interactive user:
- restart the resident Remote if the process is absent;
- if the process exists but last successful handshake is stale, restart
  **only** when the private Gateway TCP endpoint is reachable and the process
  is no longer freshly started;
- never restart WireGuard, modify VPN settings or cycle the process
  repeatedly just because the tunnel is unavailable.

User commands: `nexo doctor`, `nexo remote doctor`,
`nexo remote ensure` and `nexo remote status`.
The heartbeat marker is local and contains no credentials.

The root broker cannot repair a **physically disconnected client**, an
uninstalled WireGuard tunnel or a broken upstream UDP path; those require
local STI diagnostic evidence. Do not claim otherwise.

## Testing and rollout status

- 51/51 selected isolated tests passed on 2026-10-16 against GitHub-hash
  verified gateway broker, root agent worker, portal and Docker tests.
  This includes three additional STI VPN fixed-scope security tests.
- Atomic health marker passed a direct filesystem smoke test (create,
  replace, no secret fields). Windows watchdog structure inspected
  statically; real Windows Scheduled Task lifecycle is still unverified.
- The Gateway runs in `0.8.0` in production. This PR remains **source
  only** until the Gateway image, resident root agent and STI Windows
  updater are deployed in a controlled sequence and observed end-to-end.
- Do not disrupt the parallel Somos o Enigma Play AAB runner. Confirm it
  is finished before rolling out NEXO infrastructure on the same VPS.

## Security acceptance

* Shell injection and extra argv/options are rejected in BOTH layers.
* Actions can only target named Docker objects; no arbitrary command/script.
* Mutations require two gates: a fresh biometric root lease plus an exact
  one-time owner portal grant; both checked again when queuing.
* A different container, operation, network or agent instance needs a different
  approval.
* The root terminal gate is unchanged, as is the independent root passkey
  authorization and 15-minute lease.
* No service, volume, schema or network was modified by this candidate branch.
