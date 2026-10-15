#!/bin/sh
# Owner-only command installed on the VPS; authorization is not exposed via MCP.
set -eu
export NEXO_DEVICES_DB=/var/lib/docker/volumes/nexo-gateway_nexo_devices_state/_data/devices.sqlite3
exec /usr/bin/python3 /opt/nexo-releases/approval-20261015/scripts/nexo_approve.py "$@"
