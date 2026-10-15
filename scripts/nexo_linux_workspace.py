"""Bounded Linux workspace writes. Never write into deployed code or other services."""
import hashlib
import os
from pathlib import Path
import tempfile

ROOT = Path("/var/lib/nexo/workspace")
MAX_BYTES = 65536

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

def write_text(relative, content, expected_sha256):
    if not isinstance(content, str):
        raise ValueError("Text required")
    data = content.encode("utf-8")
    if len(data) > MAX_BYTES:
        raise ValueError("Content too large")
    path = target(relative)
    if not path.parent.is_dir():
        raise ValueError("Parent directory missing")
    if path.exists():
        if not path.is_file() or path.is_symlink():
            raise ValueError("Not a regular file")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if expected_sha256 != actual:
            raise ValueError("SHA-256 conflict")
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
    return {"ok": True, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
