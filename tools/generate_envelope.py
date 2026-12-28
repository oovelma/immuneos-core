#!/usr/bin/env python3
"""
Minimal ImmuneOS check-up envelope generator (v1).
Produces a canonical JSON envelope ready for local signing.
Requires: pip install cryptography
"""
import json
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from canonical import canonical_json, sha256_hex
from keys import create_pair, load_or_create


def generate_keypair(path_prefix: str = "device-local"):
    return create_pair(Path(f"{path_prefix}.priv"), Path(f"{path_prefix}.pub"))


def generate_envelope(manifest_sha256: str, acceptance_sha256: str, log_sha256: str, prev: str | None = None) -> dict:
    now = datetime.now(timezone.utc)
    envelope = {
        "schema_version": "1.0",
        "timestamp_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "package_version": "0.1.0",
        "manifest_sha256": manifest_sha256,
        "acceptance_sha256": acceptance_sha256,
        "log_sha256": log_sha256,
        "prev_envelope_sha256": prev,
        "verification_result": "pass",
        "policy_envelope": {
            "purpose": "local-checkup",
            "valid_until": (now + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kill_conditions": ["mismatch", "expired"]
        },
        "hash_alg": "sha256"
    }
    return envelope


def sign_envelope(envelope: dict, private_key) -> dict:
    to_sign = {k: v for k, v in envelope.items() if k != "signatures"}
    digest = canonical_json(to_sign).encode("utf-8")
    signature = private_key.sign(digest)
    envelope["signatures"] = [{
        "alg": "ed25519",
        "key_id": "device-local-001",
        "sig": signature.hex()
    }]
    return envelope


def main() -> int:
    try:
        acceptance = Path("ACCEPTANCE.txt")
        if not acceptance.is_file() or not acceptance.read_text(encoding="utf-8").strip():
            raise ValueError("ACCEPTANCE.txt missing/empty")
        private_key, _ = load_or_create(Path("device-local.priv"), Path("device-local.pub"))
        empty = sha256_hex(b"")
        signed = sign_envelope(generate_envelope(empty, empty, empty), private_key)
        output = Path("examples/generated-envelope.json")
        if output.is_symlink():
            raise ValueError("output must not be a symbolic link")
        output.write_text(json.dumps(signed, indent=2), encoding="utf-8")
        print("Generated examples/generated-envelope.json")
        return 0
    except Exception as e:
        print(json.dumps({"status": "fail", "reason": str(e) or type(e).__name__}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
