#!/usr/bin/env python3
"""
Minimal offline single-device ImmuneOS check-up runner (v1).
Fail-closed. Zero network. Local loop: generate/sign/verify.
"""
import json
import sys
import shutil
import subprocess
from pathlib import Path
from datetime import datetime, timezone, timedelta

sys.path.insert(0, str(Path(__file__).resolve().parent))
from canonical import canonical_json, sha256_hex
from keys import load_or_create_in_dir
from signer import LocalFileSigner
from verify import _load_envelope


def load_or_generate_key(key_dir: Path):
    private_key, _ = load_or_create_in_dir(key_dir)
    return private_key, Path(key_dir) / "device-local.pub"


def clear_stale(out_dir: Path):
    if out_dir.is_symlink():
        raise ValueError(f"output directory must not be a symbolic link: {out_dir}")
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)


def _reject_constant(value):
    raise ValueError(f"invalid JSON number: {value}")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def previous_hash(previous: Path) -> str:
    try:
        envelope = _load_envelope(previous)
        return sha256_hex(canonical_json(envelope).encode("utf-8"))
    except Exception as e:
        raise ValueError(f"previous envelope could not be read: {e}") from e


def run(out_dir: Path, previous: Path | None = None) -> int:
    acceptance = Path("ACCEPTANCE.txt")
    manifest = Path("manifest.json")
    if not acceptance.is_file() or not manifest.is_file():
        raise ValueError("ACCEPTANCE.txt missing/empty or manifest.json missing")
    acceptance_bytes = acceptance.read_bytes()
    if not acceptance_bytes.decode("utf-8").strip():
        raise ValueError("ACCEPTANCE.txt missing/empty or manifest.json missing")
    manifest_bytes = manifest.read_bytes()
    try:
        manifest_data = json.loads(
            manifest_bytes.decode("utf-8"),
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_object,
        )
        if not isinstance(manifest_data, dict):
            raise ValueError("manifest must be a JSON object")
    except ValueError as e:
        raise ValueError(f"manifest.json invalid: {e}") from e

    prev_hash = previous_hash(previous) if previous is not None else None

    key_dir = Path.home() / ".immuneos-core" / "keys"
    signer = LocalFileSigner(key_dir)
    pub_path = signer.pub_path

    log_lines = [
        f"Check-up started: {datetime.now(timezone.utc).isoformat()}",
        "Manifest present and is a JSON object: True",
        "Acceptance present and non-empty: True",
        "Local input checks complete (offline)",
    ]
    log_path = out_dir / "checkup.log"
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    now = datetime.now(timezone.utc)
    env = {
        "schema_version": "1.0",
        "timestamp_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "package_version": "0.1.0",
        "manifest_sha256": sha256_hex(manifest_bytes),
        "acceptance_sha256": sha256_hex(acceptance_bytes),
        "log_sha256": sha256_hex(log_path.read_bytes()),
        "prev_envelope_sha256": prev_hash,
        "verification_result": "pass",
        "policy_envelope": {
            "purpose": "local-checkup",
            "valid_until": (now + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kill_conditions": ["mismatch", "expired"]
        },
        "hash_alg": "sha256"
    }

    signature = signer.sign(canonical_json(env).encode("utf-8"))
    env["signatures"] = [{
        "alg": "ed25519",
        "key_id": signer.key_id(),
        "sig": signature.hex()
    }]

    env_path = out_dir / "envelope.json"
    env_path.write_text(json.dumps(env, indent=2), encoding="utf-8")

    command = [sys.executable, str(Path(__file__).resolve().parent / "verify.py"), str(env_path), str(pub_path),
               "--manifest", str(manifest), "--acceptance", str(acceptance), "--log", str(log_path)]
    if previous is not None:
        command.extend(["--previous", str(previous)])
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise ValueError("post-generation verification failed: " + result.stdout + result.stderr)
    verified = json.loads(result.stdout)
    if verified.get("status") != "pass" or verified.get("signature_verified") is not True:
        raise ValueError("post-generation verification did not confirm the signature")
    if previous is not None and verified.get("chain_verified") is not True:
        raise ValueError("post-generation verification did not confirm the previous envelope")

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
    (out_dir / "status.json").write_text(json.dumps(status, indent=2), encoding="utf-8")

    print(json.dumps({"status": "pass", "output": str(out_dir), "public_key": str(pub_path)}))
    return 0


def main():
    out_dir = Path("run-out")
    previous = None
    args = sys.argv[1:]
    try:
        if args in (["--help"], ["-h"]):
            print("Usage: python3 tools/run_checkup.py [--previous PATH]\n"
                  "Runs in the current directory using ACCEPTANCE.txt and manifest.json.\n"
                  "--previous links to a saved envelope stored outside run-out/.")
            return 0
        if args:
            if len(args) == 2 and args[0] == "--previous":
                value = args[1]
            elif len(args) == 1 and args[0].startswith("--previous="):
                value = args[0][len("--previous="):]
            else:
                raise ValueError("usage: run_checkup.py [--previous PATH]")
            if not value:
                raise ValueError("--previous requires a path")
            previous = Path(value)
            resolved = previous.resolve()
            output = out_dir.resolve()
            if resolved == output or output in resolved.parents:
                raise ValueError("previous envelope is inside run-out/; copy it outside run-out/ first")
    except (ValueError, OSError, RuntimeError) as e:
        print(json.dumps({"status": "fail", "reason": str(e)}))
        return 1

    try:
        clear_stale(out_dir)
    except Exception as e:
        print(json.dumps({"status": "fail", "reason": f"could not clear output: {e}"}))
        return 1

    try:
        return run(out_dir, previous)
    except Exception as e:
        reason = str(e) or type(e).__name__
        try:
            clear_stale(out_dir)
        except Exception as cleanup:
            reason += f"; could not clear output: {cleanup}"
        print(json.dumps({"status": "fail", "reason": reason}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
