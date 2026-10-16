"""Emit a short-lived cryptographic proof that a read-only plan originated
in the authenticated NEXO Gateway database. NO execution or approval granted.

Disabled by default, and never loads a signing key from environment text.
This module is NOT wired to the public HTTP API or running server.
"""
import base64
import hashlib
import os
from pathlib import Path
import secrets
import stat
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from command_audit import digest
from admin_plans import init as init_plans

PURPOSE="NEXO readonly Gateway-origin assertion v1"
ISSUER="nexo-gateway"
OWNER_VPS_ID="65c46fdc-405b-449c-aaad-0deb53546a34"
SCOPE=("git.status","nexo-commander")
TTL=90
ENABLE_FLAG="NEXO_READONLY_PLAN_SIGNING_ENABLED"
SECRET_PATH=Path("/run/secrets/nexo-gateway-plan-signing-key")


def _uuid(value):
    try:
        return isinstance(value,str) and str(uuid.UUID(value))==value
    except (TypeError,ValueError):
        return False


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _canonical(value):
    import json
    return json.dumps(value, sort_keys=True, separators=(",",":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def load_signing_key(path=SECRET_PATH, *, expected_uid=None):
    """Read exactly 32 bytes from an owner-only regular file; reject symlinks."""
    path=Path(path)
    if expected_uid is None:
        expected_uid=os.geteuid()
    if path.is_symlink() or path.parent.is_symlink():
        raise PermissionError("Gateway signer key cannot be a symlink")
    parent=path.parent.stat()
    if parent.st_uid not in (0, expected_uid) or parent.st_mode&0o022:
        raise PermissionError("Gateway signer key directory is unsafe")
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    try:
        meta=os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode)
                or meta.st_uid!=expected_uid
                or stat.S_IMODE(meta.st_mode)&0o077
                or meta.st_size!=32):
            raise PermissionError("Gateway signing key permissions refused")
        secret=os.read(fd,33)
    finally:
        os.close(fd)
    if len(secret)!=32:
        raise ValueError("Invalid Ed25519 signing key")
    return Ed25519PrivateKey.from_private_bytes(secret)


def sign_existing_plan(db, plan_id, *, key_path=SECRET_PATH, now=None):
    """Produce origin attestation from a CURRENT exact database plan.

    Do not return a signed envelope for arbitrary client-supplied properties.
    Preview plans never become executable by calling this function.
    """
    if os.environ.get(ENABLE_FLAG)!="yes":
        return {"error":"Gateway read-only plan attestation disabled"}
    if not _uuid(plan_id):
        return {"error":"Invalid plan identifier"}
    now=int(time.time()) if now is None else now
    if type(now)!=int or now<0:
        return {"error":"Invalid plan clock"}
    init_plans(db)
    row=db.execute("""SELECT device_id,task_id,operation,target,description,
        risk,impact,validation,manifest_sha256,created,expires,state
        FROM nexo_admin_plans WHERE plan_id=?""",(plan_id,)).fetchone()
    if not row:
        return {"error":"Plan not found"}
    (device,task,operation,target,description,risk,impact,
     validation,manifest,created,expires,state)=row
    if (device!=OWNER_VPS_ID or (operation,target)!=SCOPE
            or state!="preview_only" or type(created)!=int
            or type(expires)!=int or not created<=now<expires):
        return {"error":"Plan not eligible for read-only attestation"}
    original={"device_id":device,"task_id":task,"operation":operation,
              "target":target,"description":description,"risk":risk,
              "impact":impact,"validation":validation,"executable":False}
    if not isinstance(manifest,str) or not secrets.compare_digest(
            digest(original),manifest):
        return {"error":"Stored plan manifest does not match"}
    # The verifier owns the field/schema checks; no unbounded plan age.
    if not isinstance(task,str) or not 3<=len(task)<=64:
        return {"error":"Invalid plan task"}
    claims={"purpose":PURPOSE,"issuer":ISSUER,
            "plan_id":plan_id,"task_id":task,
            "device_id":OWNER_VPS_ID,
            "operation":operation,"target":target,
            "issued_at":now,"expires_at":min(expires,now+TTL),
            "nonce":_b64(secrets.token_bytes(32)),
            "description_sha256":hashlib.sha256(
                description.encode("utf-8")).hexdigest(),
            "plan_manifest_sha256":manifest}
    try:
        private=load_signing_key(key_path)
    except (OSError,ValueError,PermissionError):
        return {"error":"Protected signing key not provisioned"}
    return {"claims":claims,"signature":_b64(private.sign(_canonical(claims)))}
