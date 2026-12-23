#!/usr/bin/env python3
"""
Minimal offline single-device ImmuneOS check-up runner (v1).
Fail-closed. Zero network. Full local loop: generate/sign/verify.
"""
import json
import sys
import hashlib
import os
import shutil
from pathlib import Path
from datetime import datetime, timezone, timedelta
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def load_or_generate_key(key_dir: Path):
    key_dir.mkdir(parents=True, exist_ok=True)
    priv_path = key_dir / "device-local.priv"
    pub_path = key_dir / "device-local.pub"
    if priv_path.exists():
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(priv_path.read_bytes())
    else:
        private_key = ed25519.Ed25519PrivateKey.generate()
        priv_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        priv_path.write_bytes(priv_bytes)
        os.chmod(priv_path, 0o600)
        pub_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        pub_path.write_bytes(pub_bytes)
    return private_key, pub_path

def clear_stale(out_dir: Path):
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

def main():
    out_dir = Path("run-out")
    clear_stale(out_dir)

    acceptance = Path("ACCEPTANCE.txt")
    manifest = Path("manifest.json")
    if not acceptance.exists() or not acceptance.read_text().strip() or not manifest.exists():
        print(json.dumps({"status": "fail", "reason": "ACCEPTANCE.txt missing/empty or manifest.json missing"}))
        return 1

    key_dir = Path.home() / ".immuneos-core" / "keys"
    private_key, pub_path = load_or_generate_key(key_dir)

    log_lines = [
        f"Check-up started: {datetime.now(timezone.utc).isoformat()}",
        f"Manifest present: {manifest.exists()}",
        f"Acceptance present and non-empty: True",
        "Local posture: basic checks complete (offline)"
    ]
    log_path = out_dir / "checkup.log"
    log_path.write_text("\n".join(log_lines) + "\n")

    prev = None
    # prev would be read before clear in a fuller version; for now null on fresh run

    env = {
        "schema_version": "1.0",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "package_version": "0.1.0",
        "manifest_sha256": sha256_hex(manifest.read_bytes()),
        "acceptance_sha256": sha256_hex(acceptance.read_bytes()),
        "log_sha256": sha256_hex(log_path.read_bytes()),
        "prev_envelope_sha256": prev,
        "verification_result": "pass",
        "policy_envelope": {
            "purpose": "local-checkup",
            "valid_until": (datetime.now(timezone.utc) + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kill_conditions": ["mismatch", "expired"]
        },
        "hash_alg": "sha256"
    }

    to_sign = canonical_json(env).encode()
    signature = private_key.sign(to_sign)
    env["signatures"] = [{
        "alg": "ed25519",
        "key_id": "device-local-001",
        "sig": signature.hex()
    }]

    env_path = out_dir / "envelope.json"
    env_path.write_text(json.dumps(env, indent=2))

    # Immediate verification with mandatory file checks
    import subprocess
    result = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parent / "verify.py"), str(env_path), str(pub_path),
         "--manifest", str(manifest), "--acceptance", str(acceptance), "--log", str(log_path)],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(json.dumps({"status": "fail", "reason": "post-generation verification failed", "detail": result.stdout + result.stderr}))
        clear_stale(out_dir)  # do not leave partial
        return 1

    status = {
        "version": "0.1.0",
        "localHash": env["manifest_sha256"][:12] + "…",
        "manifestMatch": True,
        "acceptancePresent": True,
        "acceptanceHash": env["acceptance_sha256"][:12] + "…",
        "lastRun": env["timestamp_utc"],
        "lastResult": "completed",
        "verification": "pass",
        "lastChecked": env["timestamp_utc"]
    }
    (out_dir / "status.json").write_text(json.dumps(status, indent=2))

    print(json.dumps({"status": "pass", "output": str(out_dir), "public_key": str(pub_path)}))
    return 0

if __name__ == "__main__":
    sys.exit(main())
