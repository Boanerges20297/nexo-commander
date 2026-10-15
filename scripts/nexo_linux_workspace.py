"""Atomic, version-checked Linux workspace writes with bounded backups.

This is a deliberately isolated workspace, not a global admin filesystem API.
"""
import hashlib
import os
from pathlib import Path
import tempfile
import time

ROOT = Path("/var/lib/nexo/workspace")
MAX_BYTES = 65536
BACKUP_VERSIONS = 2


def target(relative):
    if not isinstance(relative, str) or not relative or len(relative) > 240:
        raise ValueError("Invalid path")
    if "\\x00" in relative or "\\" in relative:
        raise ValueError("Invalid path")
    parts = relative.split("/")
    if any(p in ("", ".", "..") or p.startswith(".") for p in parts):
        raise ValueError("Invalid path")
    base = ROOT.resolve(strict=True)
    candidate = base.joinpath(*parts)
    if not candidate.resolve(strict=False).is_relative_to(base):
        raise ValueError("Outside workspace")
    if candidate.is_symlink():
        raise ValueError("Symlink not allowed")
    return candidate


def _backup(relative, data):
    vault = ROOT / ".nexo-backups"
    vault.mkdir(mode=0o700, exist_ok=True)
    if vault.is_symlink() or not vault.resolve().is_relative_to(ROOT.resolve()):
        raise ValueError("Unsafe backup directory")
    key = hashlib.sha256(relative.encode("utf-8")).hexdigest()[:24]
    name = f"{key}.{time.time_ns()}.bak"
    fd, temp = tempfile.mkstemp(prefix=".tmp-", dir=vault)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, vault / name)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return key


def _prune_backups(key):
    vault = ROOT / ".nexo-backups"
    versions = sorted(vault.glob(f"{key}.*.bak"))
    for old in versions[:-BACKUP_VERSIONS]:
        if old.is_file() and not old.is_symlink():
            old.unlink()


def write_text(relative, content, expected_sha256):
    if not isinstance(content, str):
        raise ValueError("Text required")
    data = content.encode("utf-8")
    if len(data) > MAX_BYTES:
        raise ValueError("Content too large")
    path = target(relative)
    if not path.parent.is_dir():
        raise ValueError("Parent directory missing")
    backup_key = None
    if path.exists():
        if not path.is_file() or path.is_symlink():
            raise ValueError("Not a regular file")
        existing = path.read_bytes()
        actual = hashlib.sha256(existing).hexdigest()
        if expected_sha256 != actual:
            raise ValueError("SHA-256 conflict")
        backup_key = _backup(relative, existing)
    elif expected_sha256 != "NEW":
        raise ValueError("Expected NEW")
    fd, temp = tempfile.mkstemp(prefix=".nexo-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    if backup_key:
        _prune_backups(backup_key)
    return {"ok": True, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
