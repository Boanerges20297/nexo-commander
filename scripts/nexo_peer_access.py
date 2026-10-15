#!/usr/bin/env python3
"""Mirror explicit WireGuard network permissions to one separately enrolled NEXO PC.

Copies ONLY existing allow/forward/NAT rules whose source is the owner's peer;
never copies private keys, DB entries, DROP rules, or creates VPN clients.
Runs inside existing NEXO WireGuard route reconciliation, no broad subnet ACL.
"""
import argparse
import ipaddress
from pathlib import Path
import shlex
import sqlite3
import subprocess
import sys

DB = Path("/opt/wg-easy/wg-easy.db")
WG_CONTAINER = "wg-easy"
SOURCE_NAME = "boanerges"
SOURCE_IP = ipaddress.IPv4Address("10.8.0.2")
TARGET_NAME = "NEXO-STI01"
SUBNET = ipaddress.IPv4Network("10.8.0.0/24")
SCOPES = (
    ("filter", "VPN_RESTRICTED", {"ACCEPT"}),
    ("nat", "PREROUTING", {"DNAT"}),
    ("nat", "POSTROUTING", {"MASQUERADE", "SNAT"}),
)


def run(*argv, check=True):
    return subprocess.run(argv, check=check, text=True, capture_output=True)


def registered_peer():
    if not DB.is_file():
        raise RuntimeError("wg-easy DB ausente; nenhuma alteracao feita")
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5) as db:
        records = db.execute(
            "SELECT name, ipv4_address, enabled FROM clients_table "
            "WHERE name IN (?, ?)", (SOURCE_NAME, TARGET_NAME)
        ).fetchall()
    by_name = {name: (ip, enabled) for name, ip, enabled in records}
    source = by_name.get(SOURCE_NAME)
    if source != (str(SOURCE_IP), 1):
        raise RuntimeError("Peer proprietario inesperado: abortando")
    peer = by_name.get(TARGET_NAME)
    if peer is None:
        return None
    ip, enabled = peer
    try:
        addr = ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError as exc:
        raise RuntimeError("IP NEXO-STI01 invalido") from exc
    if enabled != 1 or addr not in SUBNET or addr in (SOURCE_IP, SUBNET.network_address, SUBNET.broadcast_address) or addr == ipaddress.IPv4Address("10.8.0.1"):
        raise RuntimeError("Peer NEXO-STI01 desabilitado ou IP inesperado")
    return addr


def iptables_args(table, *args):
    return ("docker", "exec", WG_CONTAINER, "iptables", "-t", table, *args)


def valid_source_rule(tokens, chain, actions):
    if len(tokens) < 6 or tokens[:2] != ["-A", chain]:
        return False
    try:
        sindex = tokens.index("-s")
        jindex = tokens.index("-j")
        ip = ipaddress.IPv4Network(tokens[sindex + 1], strict=False)
        return (ip.version == 4 and ip.prefixlen == 32 and
                ip.network_address == SOURCE_IP and
                tokens[jindex + 1] in actions)
    except (ValueError, IndexError):
        return False


def desired_rules(target):
    result = []
    for table, chain, actions in SCOPES:
        output = run(*iptables_args(table, "-S", chain)).stdout
        rules = []
        for raw in output.splitlines():
            tokens = shlex.split(raw)
            if not valid_source_rule(tokens, chain, actions):
                continue
            option = tokens[2:]
            i = option.index("-s")
            option[i + 1] = f"{target}/32"
            if option not in rules:
                rules.append(option)
        result.append((table, chain, rules))
    return result


def exists(table, chain, args):
    p = run(*iptables_args(table, "-C", chain, *args), check=False)
    return p.returncode == 0


def effective(table, chain, args):
    """Require a matching ACCEPT to precede any DROP affecting this peer."""
    if table != "filter":
        return exists(table, chain, args)
    source = ipaddress.IPv4Address(args[args.index("-s") + 1].split("/")[0])
    destination = ipaddress.IPv4Address(args[args.index("-d") + 1].split("/")[0])
    for raw in run(*iptables_args(table, "-S", chain)).stdout.splitlines():
        entry = shlex.split(raw)
        if entry[:2] != ["-A", chain]:
            continue
        if entry[2:] == list(args):
            return True
        if "-j" not in entry or entry[entry.index("-j") + 1] != "DROP":
            continue
        if "-d" in entry and destination not in ipaddress.IPv4Network(entry[entry.index("-d") + 1], strict=False):
            continue
        if "-s" in entry and source not in ipaddress.IPv4Network(entry[entry.index("-s") + 1], strict=False):
            continue
        if "-p" in entry and entry[entry.index("-p") + 1] != "tcp":
            continue
        if "--dport" in entry and entry[entry.index("--dport") + 1] != args[args.index("--dport") + 1]:
            continue
        return False
    return False


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("action", choices=("plan", "check", "apply"), nargs="?", default="plan")
    action = cli.parse_args().action

    target = registered_peer()
    if target is None:
        if action == "apply":
            print("NEXO-STI01 ainda nao existe no wg-easy; sem mudancas")
            return 0
        print("NEXO-STI01 ainda nao existe no wg-easy")
        return 2

    if run("docker", "inspect", "-f", "{{.State.Running}}", WG_CONTAINER).stdout.strip() != "true":
        raise RuntimeError("wg-easy nao esta em execucao")

    groups = desired_rules(target)
    if not any(rules for _, _, rules in groups):
        raise RuntimeError("Nenhuma regra de origem boanerges encontrada; sem alteracoes")
    added = 0
    missing = 0
    for table, chain, rules in groups:
        missing_here = [r for r in rules if not effective(table, chain, r)]
        missing += len(missing_here)
        if action == "apply":
            # Insert in reverse order at index 1 to preserve owner's rule precedence.
            for args in reversed(missing_here):
                run(*iptables_args(table, "-I", chain, "1", *args))
                added += 1
        print(f"{table}/{chain}: base={len(rules)} faltando={len(missing_here)}")
    print(f"peer={TARGET_NAME} ip={target} aplicadas={added} pendentes={missing if action != 'apply' else 0}")
    return 1 if action == "check" and missing else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, sqlite3.Error, subprocess.CalledProcessError, RuntimeError, ValueError) as exc:
        print(f"NEXO peer access: {type(exc).__name__}: {str(exc)[:200]}", file=sys.stderr)
        raise SystemExit(1)
