#!/bin/sh
# NEXO agent-hub owner-only WireGuard forwarding and isolation.
# Restricts VPN ingress to boanerges peer 10.8.0.2.
# Does not alter existing VPN peer definitions or routes to other services.
set -eu
ACTION="${1:---check}"
OWNER="10.8.0.2"
VPN_GW="10.8.0.1"
NEXO="172.16.4.21"
TCP_PORT="18767"
C_PORT="8001"
WG_CONTAINER="wg-easy"
NEXO_CONTAINER="nexo-agent-hub"

ipt() { docker exec "$WG_CONTAINER" iptables "$@"; }
nat() { ipt -t nat "$@"; }
dnat_exists() {
    nat -C PREROUTING -i wg0 -s "$OWNER/32" -d "$VPN_GW/32" \
        -p tcp --dport "$TCP_PORT" -j DNAT --to-destination "$NEXO:$C_PORT" >/dev/null 2>&1
}
snat_exists() {
    nat -C POSTROUTING -s "$OWNER/32" -d "$NEXO/32" -p tcp --dport "$C_PORT" -j MASQUERADE >/dev/null 2>&1
}
allow_exists() {
    ipt -C VPN_RESTRICTED -s "$OWNER/32" -d "$NEXO/32" \
        -p tcp --dport "$C_PORT" -j ACCEPT >/dev/null 2>&1
}
deny_exists() {
    ipt -C VPN_RESTRICTED -d "$NEXO/32" -j DROP >/dev/null 2>&1
}
allow_before_deny() {
    # iptables -C checks existence, not order: an earlier DROP shadows ACCEPT.
    docker exec "$WG_CONTAINER" iptables -S VPN_RESTRICTED | awk \
        -v source="$OWNER/32" -v destination="$NEXO/32" -v port="$C_PORT" '
        $1 == "-A" && $2 == "VPN_RESTRICTED" {
            index_in_chain++
            if (index($0, "-s " source " ") &&
                index($0, "-d " destination " ") &&
                index($0, "--dport " port " ") &&
                index($0, "-j ACCEPT") && !first_allow)
                first_allow = index_in_chain
            if (index($0, "-d " destination " ") &&
                index($0, "-j DROP") && !first_deny)
                first_deny = index_in_chain
        }
        END { exit !(first_allow && (!first_deny || first_allow < first_deny)) }
        '
}
verify() {
    docker inspect -f '{{.State.Running}}' "$WG_CONTAINER" | grep -qx true
    docker inspect -f '{{.State.Running}}' "$NEXO_CONTAINER" | grep -qx true
    python3 - <<'PY'
import json, sqlite3, subprocess, sys
owner='boanerges'
ip='10.8.0.2'
db=sqlite3.connect('file:/opt/wg-easy/wg-easy.db?mode=ro', uri=True)
row=db.execute('SELECT name, ipv4_address, enabled FROM clients_table WHERE name=?',(owner,)).fetchone()
if row!=(owner,ip,1):
    sys.exit('ABORT: VPN owner identity/address changed')
net=json.loads(subprocess.check_output(['docker','inspect','nexo-agent-hub','--format','{{json .NetworkSettings.Networks}}'], text=True))
entry=net.get('wg-easy_default') or {}
if entry.get('IPAddress') != '172.16.4.21':
    sys.exit('ABORT: NEXO private address/network changed')
PY
}
remove() {
    if snat_exists; then
        nat -D POSTROUTING -s "$OWNER/32" -d "$NEXO/32" \
          -p tcp --dport "$C_PORT" -j MASQUERADE
    fi
    if dnat_exists; then
        nat -D PREROUTING -i wg0 -s "$OWNER/32" -d "$VPN_GW/32" \
          -p tcp --dport "$TCP_PORT" -j DNAT --to-destination "$NEXO:$C_PORT"
    fi
    if allow_exists; then
        ipt -D VPN_RESTRICTED -s "$OWNER/32" -d "$NEXO/32" \
          -p tcp --dport "$C_PORT" -j ACCEPT
    fi
    if deny_exists; then
        ipt -D VPN_RESTRICTED -d "$NEXO/32" -j DROP
    fi
}
case "$ACTION" in
  --check)
    verify
    if dnat_exists && snat_exists && allow_exists && deny_exists && allow_before_deny; then
        echo 'NEXO VPN owner-only route and ACL: active'
    else
        echo 'NEXO VPN route or ACL incomplete'
        exit 1
    fi
    ;;
  --apply)
    if ! verify; then
        echo 'NEXO VPN prerequisite failed; withdrawing prior route/ACL if present' >&2
        remove
        exit 1
    fi
    # Two NEXO-specific filter rules run BEFORE existing VPN_RESTRICTED policy.
    # Preserve any existing NEXO rules by checking first, and never alter others.
    if ! deny_exists; then
        ipt -I VPN_RESTRICTED 1 -d "$NEXO/32" -j DROP
        echo 'NEXO VPN deny-by-default installed'
    fi
    if ! allow_before_deny; then
        ipt -I VPN_RESTRICTED 1 -s "$OWNER/32" -d "$NEXO/32" \
          -p tcp --dport "$C_PORT" -j ACCEPT
        echo 'NEXO owner-only VPN allowance restored before DROP'
    fi
    # Ensure symmetric replies: the NEXO container has no route to the WG client subnet.
    # SNAT only boanerges -> NEXO:8001. Other services and peers are unchanged.
    if ! snat_exists; then
        nat -A POSTROUTING -s "$OWNER/32" -d "$NEXO/32" \
          -p tcp --dport "$C_PORT" -j MASQUERADE
        echo 'NEXO owner-only VPN reply NAT installed'
    fi
    if ! dnat_exists; then
        nat -A PREROUTING -i wg0 -s "$OWNER/32" -d "$VPN_GW/32" \
          -p tcp --dport "$TCP_PORT" -j DNAT --to-destination "$NEXO:$C_PORT"
        echo 'NEXO owner-only VPN forwarding installed'
    fi
    # Mirror explicit boanerges network permissions to NEXO-STI01, when that
    # independent wg-easy peer exists. Never change the boanerges peer.
    python3 "$(dirname "$0")/nexo_peer_access.py" apply
    ;;
  --remove)
    remove
    echo 'NEXO-only VPN route and ACL removed, other rules unchanged'
    ;;
  *)
    echo 'Usage: sh scripts/nexo_wg_route.sh [--check|--apply|--remove]' >&2
    exit 2
    ;;
esac
