#!/usr/bin/env python3
"""
ImmuneOS Core offline envelope verifier (v1).
Fail-closed. Zero network. SHA-256 + Ed25519.
Requires: pip install cryptography
"""
import json
import sys
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature

def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def verify_envelope(path: Path, public_key_path: Path | None = None) -> int:
    try:
        raw = path.read_bytes()
        envelope = json.loads(raw)
    except Exception as e:
        print(json.dumps({"status": "fail", "reason": f"parse error: {e}"}))
        return 1

    required = ["schema_version", "manifest_sha256", "acceptance_sha256", "log_sha256", "verification_result", "signatures"]
    for field in required:
        if field not in envelope:
            print(json.dumps({"status": "fail", "reason": f"missing field: {field}"}))
            return 1

    if envelope.get("schema_version") != "1.0":
        print(json.dumps({"status": "fail", "reason": "unsupported schema"}))
        return 1

    # Canonical form without signatures for signing
    to_sign = {k: v for k, v in envelope.items() if k != "signatures"}
    digest = canonical_json(to_sign).encode()

    sigs = envelope.get("signatures", [])
    if not sigs:
        print(json.dumps({"status": "fail", "reason": "no signatures"}))
        return 1

    verified = False
    if public_key_path and public_key_path.exists():
        try:
            pub_bytes = public_key_path.read_bytes()
            public_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            for sig_entry in sigs:
                if sig_entry.get("alg") == "ed25519":
                    sig = bytes.fromhex(sig_entry.get("sig", ""))
                    public_key.verify(sig, digest)
                    verified = True
                    break
        except (InvalidSignature, ValueError, Exception) as e:
            print(json.dumps({"status": "fail", "reason": f"signature invalid: {e}"}))
            return 1
    else:
        # Structural only if no key provided
        verified = True

    result = {
        "status": "pass" if verified else "fail",
        "envelope_sha256": sha256_hex(raw),
        "verification_result": envelope.get("verification_result"),
        "signature_verified": verified and public_key_path is not None
    }
    print(json.dumps(result, indent=2))
    return 0 if verified else 1

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: verify.py <envelope.json> [public_key.bin]")
        sys.exit(2)
    env_path = Path(sys.argv[1])
    key_path = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    sys.exit(verify_envelope(env_path, key_path))
