#!/bin/sh
# Private NEXO WireGuard route, idempotent and separately removable.
# Only boanerges peer 10.8.0.2 -> 10.8.0.1:18766 -> NEXO 172.16.4.20:8000.
# Existing wg-easy peers, generic ACL and other DNAT services remain untouched.
set -eu
ACTION="${1:---check}"
OWNER="10.8.0.2"
VPN_GW="10.8.0.1"
NEXO="172.16.4.20"
TCP_PORT="18766"
C_PORT="8000"
WG_CONTAINER="wg-easy"
NEXO_CONTAINER="nexo-gateway"

nat() { docker exec "$WG_CONTAINER" iptables -t nat "$@"; }

rule_exists() {
    nat -C PREROUTING -i wg0 -s "$OWNER/32" -d "$VPN_GW/32" \
        -p tcp --dport "$TCP_PORT" -j DNAT --to-destination "$NEXO:$C_PORT" >/dev/null 2>&1
}

check_prerequisites() {
    docker inspect -f '{{.State.Running}}' "$WG_CONTAINER" | grep -qx true
    docker inspect -f '{{.State.Running}}' "$NEXO_CONTAINER" | grep -qx true
    python3 - <<'PY'
import json, sqlite3, subprocess, sys
owner='boanerges'
ip='10.8.0.2'
db=sqlite3.connect('file:/opt/wg-easy/wg-easy.db?mode=ro', uri=True)
row=db.execute('SELECT name, ipv4_address, enabled FROM clients_table WHERE name=?',(owner,)).fetchone()
if row!=(owner,ip,1):
    sys.exit('ABORT: unexpected owner VPN peer identity/address')
net=json.loads(subprocess.check_output(['docker','inspect','nexo-gateway','--format','{{json .NetworkSettings.Networks}}'], text=True))
entry=net.get('wg-easy_default') or {}
if entry.get('IPAddress') != '172.16.4.20':
    sys.exit('ABORT: NEXO is not on expected dedicated WG bridge address')
print('Verified VPN owner and NEXO target')
PY
}

case "$ACTION" in
  --check)
    check_prerequisites
    if rule_exists; then echo 'NEXO VPN DNAT: active'; else echo 'NEXO VPN DNAT: not installed'; fi
    ;;
  --apply)
    check_prerequisites
    if rule_exists; then
       echo 'NEXO VPN DNAT already active'
    else
       nat -A PREROUTING -i wg0 -s "$OWNER/32" -d "$VPN_GW/32" \
          -p tcp --dport "$TCP_PORT" -j DNAT --to-destination "$NEXO:$C_PORT"
       echo 'NEXO VPN DNAT installed for boanerges'
    fi
    ;;
  --remove)
    if rule_exists; then
        nat -D PREROUTING -i wg0 -s "$OWNER/32" -d "$VPN_GW/32" \
           -p tcp --dport "$TCP_PORT" -j DNAT --to-destination "$NEXO:$C_PORT"
        echo 'NEXO VPN DNAT removed'
    else
        echo 'NEXO VPN DNAT not installed'
    fi
    ;;
  *)
    echo 'Usage: sh scripts/nexo_wg_route.sh [--check|--apply|--remove]' >&2
    exit 2
    ;;
esac
