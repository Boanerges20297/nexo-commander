#!/usr/bin/env python3
"""Armazena credenciais OAuth do NEXO diretamente na VPS (sem expor no chat)."""
import getpass
import os
import re
import sys
import tempfile
from pathlib import Path

DOMAIN = "https://nexo.neuro-diagnosis.tech"
DEST = Path("/etc/nexo")
OWNER_GITHUB_ID = "19763762"  # numeric account allowlist, not a secret
CONTAINER_GID = 10001


def atomic_write(path: Path, content: str, mode: int, gid: int = 0) -> None:
    fd, name = tempfile.mkstemp(prefix=".nexo-", dir=DEST)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(name, 0, gid)
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def main() -> int:
    if os.geteuid() != 0:
        print("Execute como root: sudo python3 scripts/configure_oauth.py")
        return 2
    if not sys.stdin.isatty():
        print("Requer terminal interativo (SSH ou Console VPS da Hostinger).")
        return 2

    print("NEXO - registro local de credenciais GitHub OAuth")
    print("Nada sera enviado ao ChatGPT ou ao GitHub.")
    client_id = input("GitHub OAuth Client ID: ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_]{8,128}", client_id):
        print("Client ID invalido.")
        return 2
    secret = getpass.getpass("GitHub OAuth Client Secret (entrada oculta): ").strip()
    if len(secret) < 20 or any(ord(ch) < 33 or ord(ch) > 126 for ch in secret):
        print("Client Secret invalido. Nenhum arquivo alterado.")
        return 2

    DEST.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(DEST, 0, 0)
    os.chmod(DEST, 0o750)
    atomic_write(DEST / "oauth_client_secret", secret + "\n", 0o640, CONTAINER_GID)
    env = (
        "NEXO_PUBLIC_BASE_URL=" + DOMAIN + "\n"
        "NEXO_GITHUB_CLIENT_ID=" + client_id + "\n"
        "NEXO_ALLOWED_GITHUB_ID=" + OWNER_GITHUB_ID + "\n"
    )
    atomic_write(DEST / "oauth.env", env, 0o600)
    print("Configuracao salva em /etc/nexo (permissoes restritas).")
    print("Gateway nao foi reiniciado. HTTPS publico continua DESATIVADO.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
