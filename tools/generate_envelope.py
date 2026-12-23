#!/usr/bin/env python3
"""
Minimal ImmuneOS check-up envelope generator (v1 skeleton).
Produces a canonical JSON envelope ready for local signing.
Requires: pip install cryptography
"""
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def generate_keypair(path_prefix: str = "device-local"):
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    Path(f"{path_prefix}.priv").write_bytes(priv_bytes)
    Path(f"{path_prefix}.pub").write_bytes(pub_bytes)
    return private_key, public_key

def generate_envelope(manifest_sha256: str, acceptance_sha256: str, log_sha256: str, prev: str | None = None) -> dict:
    envelope = {
        "schema_version": "1.0",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "package_version": "0.1.0",
        "manifest_sha256": manifest_sha256,
        "acceptance_sha256": acceptance_sha256,
        "log_sha256": log_sha256,
        "prev_envelope_sha256": prev,
        "verification_result": "pass",
        "policy_envelope": {
            "purpose": "local-checkup",
            "valid_until": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kill_conditions": ["mismatch", "expired"]
        },
        "hash_alg": "sha256"
    }
    return envelope

def sign_envelope(envelope: dict, private_key) -> dict:
    to_sign = {k: v for k, v in envelope.items() if k != "signatures"}
    digest = canonical_json(to_sign).encode()
    signature = private_key.sign(digest)
    envelope["signatures"] = [{
        "alg": "ed25519",
        "key_id": "device-local-001",
        "sig": signature.hex()
    }]
    return envelope

if __name__ == "__main__":
    # Demo: generate key if needed and produce a signed sample
    priv_path = Path("device-local.priv")
    if not priv_path.exists():
        private_key, _ = generate_keypair()
    else:
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(priv_path.read_bytes())

    env = generate_envelope(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    signed = sign_envelope(env, private_key)
    Path("examples/generated-envelope.json").write_text(json.dumps(signed, indent=2))
    print("Generated examples/generated-envelope.json")
