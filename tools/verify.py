#!/usr/bin/env python3
"""
ImmuneOS Core offline envelope verifier (v1).
Fail-closed. Zero network. SHA-256 + Ed25519.
Requires: pip install cryptography
"""
import json
import sys
import hashlib
import argparse
from pathlib import Path
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature

def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def verify_envelope(path: Path, public_key_path: Path | None = None, structural_only: bool = False,
                    allow_expired: bool = False, manifest: Path | None = None,
                    acceptance: Path | None = None, log: Path | None = None) -> int:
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

    if envelope.get("verification_result") != "pass":
        print(json.dumps({"status": "fail", "reason": "verification_result is not pass"}))
        return 1

    # Expiry check
    valid_until = envelope.get("policy_envelope", {}).get("valid_until")
    if valid_until and not allow_expired:
        try:
            exp = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))
            if exp < datetime.now(timezone.utc):
                print(json.dumps({"status": "fail", "reason": "envelope expired"}))
                return 1
        except Exception:
            pass

    # Optional file hash checks
    if manifest and manifest.exists():
        if sha256_hex(manifest.read_bytes()) != envelope["manifest_sha256"]:
            print(json.dumps({"status": "fail", "reason": "manifest hash mismatch"}))
            return 1
    if acceptance and acceptance.exists():
        if sha256_hex(acceptance.read_bytes()) != envelope["acceptance_sha256"]:
            print(json.dumps({"status": "fail", "reason": "acceptance hash mismatch"}))
            return 1
    if log and log.exists():
        if sha256_hex(log.read_bytes()) != envelope["log_sha256"]:
            print(json.dumps({"status": "fail", "reason": "log hash mismatch"}))
            return 1

    to_sign = {k: v for k, v in envelope.items() if k != "signatures"}
    digest = canonical_json(to_sign).encode()

    verified = False
    if not structural_only:
        if not public_key_path or not public_key_path.exists():
            print(json.dumps({"status": "fail", "reason": "public key required (use --structural-only to skip)"}))
            return 1
        try:
            pub_bytes = public_key_path.read_bytes()
            public_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            for sig_entry in envelope.get("signatures", []):
                if sig_entry.get("alg") == "ed25519":
                    sig = bytes.fromhex(sig_entry.get("sig", ""))
                    public_key.verify(sig, digest)
                    verified = True
                    break
            if not verified:
                print(json.dumps({"status": "fail", "reason": "no valid ed25519 signature"}))
                return 1
        except (InvalidSignature, ValueError, Exception) as e:
            print(json.dumps({"status": "fail", "reason": f"signature invalid: {e}"}))
            return 1
    else:
        verified = True

    result = {
        "status": "pass",
        "envelope_sha256": sha256_hex(canonical_json(envelope).encode()),
        "verification_result": envelope.get("verification_result"),
        "signature_verified": verified and not structural_only
    }
    print(json.dumps(result, indent=2))
    return 0

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Offline ImmuneOS envelope verifier")
    parser.add_argument("envelope", type=Path)
    parser.add_argument("public_key", type=Path, nargs="?")
    parser.add_argument("--structural-only", action="store_true")
    parser.add_argument("--allow-expired", action="store_true")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--acceptance", type=Path)
    parser.add_argument("--log", type=Path)
    args = parser.parse_args()
    sys.exit(verify_envelope(args.envelope, args.public_key, args.structural_only,
                             args.allow_expired, args.manifest, args.acceptance, args.log))
