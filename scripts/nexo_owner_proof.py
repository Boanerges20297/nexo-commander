"""Independent NEXO owner passkey verification — root-owned trust only.

This module does not authorize or execute ANY administrative operation.
A Gateway boolean, earlier WebAuthn proof or GitHub login is not valid here.
The broker must verify a FRESH authenticator signature against its own
root-protected copy of the owner's WebAuthn public key.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat


ORIGIN = "https://nexo.neuro-diagnosis.tech"
RP_ID = "nexo.neuro-diagnosis.tech"
PINNED_KEY = Path("/etc/nexo/owner-passkey.json")
MAX_KEYFILE_BYTES = 8192
MAX_ASSERTION_BYTES = 12000


def encode64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode64(text, maximum=2048):
    if (not isinstance(text, str) or not 1 <= len(text) <= maximum
            or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                   for c in text)):
        raise ValueError("Non-canonical WebAuthn credential encoding")
    output = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if encode64(output) != text:
        raise ValueError("Non-canonical WebAuthn credential encoding")
    return output


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def challenge_for(*, challenge_id, plan_id, device_id, operation, target,
                  manifest_sha256, nonce, expires):
    """Domain-separated, bound to exact operation, target, device and expiry."""
    statement = {
        "purpose": "NEXO independent root-broker owner passkey proof v1",
        "challenge_id": challenge_id,
        "plan_id": plan_id,
        "device_id": device_id,
        "operation": operation,
        "target": target,
        "manifest_sha256": manifest_sha256,
        "nonce": nonce,
        "expires": expires,
    }
    return hashlib.sha256(canonical(statement)).digest()


def read_pinned_key(path=PINNED_KEY, *, expected_uid=0):
    """Read only a root-owned, non-symlink, private, pinned public key."""
    path = Path(path)
    if path.is_symlink() or path.parent.is_symlink():
        raise PermissionError("Passkey trust path must not be a symlink")
    parent = path.parent.stat()
    if parent.st_uid != expected_uid or parent.st_mode & 0o022:
        raise PermissionError("Passkey trust directory is not protected")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid
                or stat.S_IMODE(info.st_mode) & 0o077
                or info.st_size > MAX_KEYFILE_BYTES):
            raise PermissionError("Pinned credential must be owner-only regular file")
        payload = os.read(fd, MAX_KEYFILE_BYTES + 1)
        if len(payload) > MAX_KEYFILE_BYTES:
            raise ValueError("Oversized pinned credential")
    finally:
        os.close(fd)
    record = json.loads(payload.decode("utf-8"))
    if not isinstance(record, dict) or set(record) != {
            "version", "origin", "rp_id", "credential_id",
            "credential_public_key", "sha256"}:
        raise ValueError("Invalid pinned credential schema")
    if record["version"] != 1 or record["origin"] != ORIGIN or record["rp_id"] != RP_ID:
        raise ValueError("Credential trusted for a different origin or RP")
    cid = decode64(record["credential_id"], maximum=250)
    pub = decode64(record["credential_public_key"], maximum=4096)
    if not 12 <= len(cid) <= 250 or not 32 <= len(pub) <= 2048:
        raise ValueError("Pinned credential is invalid")
    calculated = hashlib.sha256(cid + b"\0" + pub).hexdigest()
    if (not isinstance(record["sha256"], str)
            or not hmac.compare_digest(record["sha256"], calculated)):
        raise ValueError("Pinned public-key fingerprint mismatch")
    return cid, pub, calculated


def verify_assertion(*, response, challenge, trusted_path=PINNED_KEY,
                     expected_uid=0, sign_count=0):
    """Verify WebAuthn signature itself. No trust in prior Gateway approval.

    Called only with a challenge independently generated from broker state.
    Consumers MUST check the single-use broker record and atomically record
    counter/state changes before using this proof in a future separate stage.
    """
    if not isinstance(challenge, bytes) or len(challenge) != 32:
        raise ValueError("Invalid independent broker challenge")
    if not isinstance(response, dict) or not isinstance(response.get("id"), str):
        raise ValueError("Invalid WebAuthn assertion")
    try:
        wire_size = len(canonical(response))
    except (TypeError, ValueError, OverflowError):
        raise ValueError("Invalid WebAuthn assertion")
    if wire_size > MAX_ASSERTION_BYTES:
        raise ValueError("WebAuthn assertion exceeds size limit")
    if type(sign_count) is not int or sign_count < 0:
        raise ValueError("Invalid stored counter")
    cid, pub, fingerprint = read_pinned_key(
        trusted_path, expected_uid=expected_uid)
    if not hmac.compare_digest(decode64(response["id"], maximum=250), cid):
        raise PermissionError("Untrusted authenticator identity")
    # Import only when verifying inside the isolated broker image. One-time
    # PUBLIC-key pinning runs on the host's stdlib-only Python without pip.
    from webauthn import verify_authentication_response
    verified = verify_authentication_response(
        credential=response,
        expected_challenge=challenge,
        expected_origin=ORIGIN,
        expected_rp_id=RP_ID,
        credential_public_key=pub,
        credential_current_sign_count=sign_count,
        require_user_verification=True,
    )
    if (not verified.user_verified
            or not hmac.compare_digest(verified.credential_id, cid)):
        raise PermissionError("Authenticator verification refused")
    counter = verified.new_sign_count
    if (type(counter) is not int or counter < 0
            or (sign_count > 0 and counter <= sign_count)):
        raise PermissionError("Authenticator counter replay")
    return {"verified": True, "sign_count": counter,
            "credential_sha256": fingerprint}
