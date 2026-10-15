"""Isolated real Unix + ECDSA WebAuthn smoke; dummy key, no real owner credential.

run this script in the nexo-maintenance-proof Docker image:
  python broker_socket_smoke.py generate
  python broker_socket_smoke.py client
It writes files ONLY under the supplied /fixture bind mount and never
creates an operation executor, privilege grant or production authorization.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import uuid

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ORIGIN="https://nexo.neuro-diagnosis.tech"
RP_ID="nexo.neuro-diagnosis.tech"
FIXTURE=Path("/fixture")
SOCKET="/run/nexo-maintenance/maintenance.sock"

def b64(data):
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def un64(value):
    import base64
    return base64.urlsafe_b64decode(value+"="*(-len(value)%4))

def generate():
    key=ec.generate_private_key(ec.SECP256R1())
    numbers=key.public_key().public_numbers()
    cose=cbor2.dumps({
        1:2,3:-7,-1:1,-2:numbers.x.to_bytes(32,"big"),
        -3:numbers.y.to_bytes(32,"big")})
    cid=secrets.token_bytes(24)
    record={"version":1,"origin":ORIGIN,"rp_id":RP_ID,
        "credential_id":b64(cid),"credential_public_key":b64(cose),
        "sha256":hashlib.sha256(cid+b"\0"+cose).hexdigest()}
    (FIXTURE/"public.json").write_text(json.dumps(record),encoding="ascii")
    (FIXTURE/"credential_id.txt").write_text(b64(cid),encoding="ascii")
    private=key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
    (FIXTURE/"private.pem").write_bytes(private)
    (FIXTURE/"private.pem").chmod(0o600)
    print("GENERATED_DUMMY_PUBLIC_KEY_ONLY")

def send(query):
    raw=json.dumps(query,sort_keys=True,separators=(",",":")).encode()
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
        client.settimeout(8)
        client.connect(SOCKET)
        client.sendall(raw)
        client.shutdown(socket.SHUT_WR)
        output=bytearray()
        while True:
            chunk=client.recv(4096)
            if not chunk:break
            output.extend(chunk)
    return json.loads(output)

def sign(challenge):
    key=serialization.load_pem_private_key((FIXTURE/"private.pem").read_bytes(),
                                           password=None)
    cid=(FIXTURE/"credential_id.txt").read_text().strip()
    client=json.dumps({
        "type":"webauthn.get","challenge":challenge,
        "origin":ORIGIN,"crossOrigin":False
    },separators=(",",":")).encode()
    auth=hashlib.sha256(RP_ID.encode()).digest()+b"\x05"+(1).to_bytes(4,"big")
    signed=key.sign(auth+hashlib.sha256(client).digest(),ec.ECDSA(hashes.SHA256()))
    return {"id":cid,"rawId":cid,"type":"public-key",
        "response":{"authenticatorData":b64(auth),
                    "clientDataJSON":b64(client),
                    "signature":b64(signed),"userHandle":None},
        "clientExtensionResults":{}}

def client():
    plan=str(uuid.uuid4())
    device=str(uuid.uuid4())
    prepared=send({"action":"prepare","plan_id":plan,"device_id":device,
                   "operation":"git.fetch","target":"nexo-commander"})
    if (prepared.get("state")!="preview_only" or prepared.get("executable") is not False):
        raise RuntimeError("Broker preflight failed: "+repr(prepared))
    assertion=sign(prepared["webauthn_challenge"])
    verified=send({"action":"prove","challenge_id":prepared["challenge_id"],
                   "response":assertion})
    if (verified.get("signature_valid") is not True
            or verified.get("executable") is not False
            or verified.get("state")!="signature_verified_preview_only"):
        raise RuntimeError("Broker independent signature failed: "+repr(verified))
    replay=send({"action":"prove","challenge_id":prepared["challenge_id"],
                 "response":assertion})
    if "error" not in replay:
        raise RuntimeError("Broker accepted a repeated signature")
    rejected=send({"action":"execute","challenge_id":prepared["challenge_id"]})
    if "error" not in rejected:
        raise RuntimeError("Broker unexpectedly executed a command")
    print("BROKER_SOCKET_REAL_ECDSA_OK")
    print("signature_checked=True replay_denied=True privileged_execution=False")

if __name__=="__main__":
    if len(sys.argv)!=2 or sys.argv[1] not in ("generate","client"):
        raise SystemExit("Usage: generate | client")
    if sys.argv[1]=="generate":generate()
    else:client()
