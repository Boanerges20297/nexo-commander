"""Verify a short-lived Gateway-signed plan's ORIGIN, not its authorization.

Experimental, pure cryptographic contract. This file exposes no command runner,
privileged broker IPC, passkey approval or operational grant. A verified plan
MUST still receive a fresh independent owner WebAuthn signature before a
separately reviewed broker can consider any operation.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nexo_owner_proof import decode64

PURPOSE="NEXO readonly Gateway-origin assertion v1"
ISSUER="nexo-gateway"
OWNER_VPS_ID="65c46fdc-405b-449c-aaad-0deb53546a34"
SCOPE=("git.status","nexo-commander")
CLAIMS=frozenset(("purpose","issuer","plan_id","task_id","device_id",
                  "operation","target","issued_at","expires_at","nonce",
                  "description_sha256","plan_manifest_sha256"))
HEX64=re.compile(r"^[0-9a-f]{64}$")
TASK=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
MAX_AGE=90
MAX_WIRE=2500


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",",":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _uuid(value):
    try:
        return isinstance(value,str) and str(uuid.UUID(value))==value
    except (TypeError,ValueError):
        return False


def verify_public_key_file(path, expected_uid=0):
    """Read pinned public key from a root-owned, private regular file."""
    path=Path(path)
    if path.is_symlink() or path.parent.is_symlink():
        raise PermissionError("Plan issuer key path must not be a symlink")
    directory=path.parent.stat()
    if directory.st_uid!=expected_uid or directory.st_mode&0o022:
        raise PermissionError("Plan issuer key directory unsafe")
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    try:
        metadata=os.fstat(fd)
        if (not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid!=expected_uid
                or stat.S_IMODE(metadata.st_mode)&0o077
                or metadata.st_size!=32):
            raise PermissionError("Pinned plan issuer key must be private")
        key=os.read(fd,33)
    finally:
        os.close(fd)
    if len(key)!=32:
        raise ValueError("Invalid Ed25519 public key length")
    return Ed25519PublicKey.from_public_bytes(key)


def verify_origin(envelope, *, trusted_key, now=None):
    """Validate origin, exact action/host and TTL; never grant execution.

    The caller MUST enforce plan state, ownership, replay and an independent
    fresh owner passkey. The returned digest is informational, not a token.
    """
    if not isinstance(envelope,dict) or set(envelope)!={"claims","signature"}:
        raise ValueError("Unexpected plan attestation envelope")
    try:
        if len(canonical(envelope))>MAX_WIRE:
            raise ValueError("Plan attestation too large")
    except (TypeError,OverflowError,UnicodeError) as exc:
        raise ValueError("Malformed plan attestation") from exc
    claims=envelope["claims"]
    if not isinstance(claims,dict) or set(claims)!=CLAIMS:
        raise ValueError("Unexpected plan claim set")
    if claims["purpose"]!=PURPOSE or claims["issuer"]!=ISSUER:
        raise PermissionError("Not an executable-readonly intent")
    if (not _uuid(claims["plan_id"])
            or not isinstance(claims["task_id"],str)
            or not TASK.fullmatch(claims["task_id"])
            or claims["device_id"]!=OWNER_VPS_ID
            or (claims["operation"],claims["target"])!=SCOPE
            or not isinstance(claims["description_sha256"],str)
            or not HEX64.fullmatch(claims["description_sha256"])
            or not isinstance(claims["plan_manifest_sha256"],str)
            or not HEX64.fullmatch(claims["plan_manifest_sha256"])):
        raise PermissionError("Plan claims outside allowed scope")
    issued=claims["issued_at"]
    expires=claims["expires_at"]
    now=int(time.time()) if now is None else now
    if (type(now)!=int or now<0 or type(issued)!=int or type(expires)!=int
            or issued<0 or not 0<expires-issued<=MAX_AGE
            or issued>now+5 or expires<=now):
        raise PermissionError("Expired or invalid Gateway plan")
    nonce=decode64(claims["nonce"],maximum=100)
    if len(nonce)!=32:
        raise ValueError("Invalid plan nonce")
    signature=decode64(envelope["signature"],maximum=100)
    if len(signature)!=64:
        raise ValueError("Invalid plan signature")
    public=verify_public_key_file(trusted_key) if isinstance(
        trusted_key,(str,Path)) else trusted_key
    if not isinstance(public,Ed25519PublicKey):
        raise TypeError("Pinned Ed25519 key required")
    public.verify(signature,canonical(claims))
    return {"origin_verified":True,
            "plan_id":claims["plan_id"],
            "manifest_sha256":claims["plan_manifest_sha256"],
            "origin_attestation_sha256":hashlib.sha256(canonical(claims)).hexdigest(),
            "operation":SCOPE[0],"target":SCOPE[1],
            "device_id":OWNER_VPS_ID,
            "executable":False}
