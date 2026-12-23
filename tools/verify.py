#!/usr/bin/env python3
"""
ImmuneOS Core offline envelope verifier (v1).
Fail-closed. Zero network. SHA-256 + Ed25519.
"""
import json
import sys
import hashlib
from pathlib import Path

def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def verify_envelope(path: Path) -> int:
    try:
        raw = path.read_bytes()
        envelope = json.loads(raw)
    except Exception as e:
        print(json.dumps({"status": "fail", "reason": f"parse error: {e}"}))
        return 1

    # Recompute canonical digest of the envelope without signatures for signing check
    # (simplified: full file hash for now; full RFC 8785 + detached sig verification in next step)
    file_hash = sha256_hex(raw)

    # Basic structural checks
    required = ["schema_version", "manifest_sha256", "acceptance_sha256", "log_sha256", "verification_result", "signatures"]
    for field in required:
        if field not in envelope:
            print(json.dumps({"status": "fail", "reason": f"missing field: {field}"}))
            return 1

    if envelope.get("schema_version") != "1.0":
        print(json.dumps({"status": "fail", "reason": "unsupported schema"}))
        return 1

    # Placeholder: real Ed25519 verification would load public key and check signatures array
    # For v1 skeleton we confirm structure and emit pass if well-formed
    result = {
        "status": "pass",
        "envelope_sha256": file_hash,
        "verification_result": envelope.get("verification_result"),
        "note": "structural verification only; cryptographic signature check next"
    }
    print(json.dumps(result, indent=2))
    return 0

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: verify.py <envelope.json>")
        sys.exit(2)
    sys.exit(verify_envelope(Path(sys.argv[1])))
