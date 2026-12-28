"""Optional Ed25519 detached cryptographic signing and verification for SBOM documents."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def generate_ed25519_keypair(private_path: Path, public_path: Path) -> None:
    """Generate a PEM-encoded Ed25519 key pair (for CI/local SBOM signing)."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def sign_sbom_bytes(payload: bytes, private_key_path: Path, *, artifact_name: str = "sbom") -> str:
    """Sign raw SBOM bytes with an Ed25519 PEM private key and return a JSON signature envelope."""
    key_obj = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(key_obj, Ed25519PrivateKey):
        raise ValueError("Signing key must be an Ed25519 private key in PEM format.")
    sig = key_obj.sign(payload)
    pub_raw = key_obj.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    envelope = {
        "algorithm": "ed25519",
        "artifact": artifact_name,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "public_key_sha256": hashlib.sha256(pub_raw).hexdigest(),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "signed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }
    return json.dumps(envelope, indent=2)


def verify_sbom_bytes(payload: bytes, envelope_json: str, public_key_path: Path) -> bool:
    """Verify an SBOM payload against its Ed25519 JSON signature envelope and public key."""
    env = json.loads(envelope_json)
    if env.get("algorithm") != "ed25519":
        return False
    if hashlib.sha256(payload).hexdigest() != env.get("sha256"):
        return False
    pub_obj = serialization.load_pem_public_key(public_key_path.read_bytes())
    if not isinstance(pub_obj, Ed25519PublicKey):
        return False
    sig = base64.b64decode(env["signature_b64"], validate=True)
    try:
        pub_obj.verify(sig, payload)
        return True
    except InvalidSignature:
        return False
