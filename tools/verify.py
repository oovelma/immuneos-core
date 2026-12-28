#!/usr/bin/env python3
"""
ImmuneOS Core offline envelope verifier (v1).
Fail-closed. Zero network. SHA-256 + Ed25519.
Requires: pip install cryptography
"""
import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature

MAX_ENVELOPE_BYTES = 1024 * 1024
HASH = re.compile(r"[0-9a-f]{64}")
SIGNATURE = re.compile(r"[0-9a-fA-F]{128}")
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
REQUIRED = [
    "schema_version", "timestamp_utc", "package_version", "manifest_sha256",
    "acceptance_sha256", "log_sha256", "verification_result", "signatures",
]
OPTIONAL = ["prev_envelope_sha256", "policy_envelope", "hash_alg"]


class VerificationError(ValueError):
    pass


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _open_regular(path: Path, nofollow: bool = False):
    path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if nofollow:
        if path.is_symlink():
            raise VerificationError(f"symbolic link not allowed: {path}")
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    f = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
        f.close()
        raise VerificationError(f"not a regular file: {path}")
    return f


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise VerificationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _bad_constant(value):
    raise VerificationError(f"invalid JSON number: {value}")


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise VerificationError(f"invalid JSON number: {value}")
    return number


def _load_envelope(path: Path) -> dict:
    try:
        with _open_regular(path) as f:
            raw = f.read(MAX_ENVELOPE_BYTES + 1)
        if len(raw) > MAX_ENVELOPE_BYTES:
            raise VerificationError("envelope is too large")
        envelope = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_bad_constant,
            parse_float=_finite_float,
        )
        canonical_json(envelope).encode("utf-8")
    except Exception as e:
        raise VerificationError(f"parse error: {e}") from e
    if not isinstance(envelope, dict):
        raise VerificationError("envelope must be a JSON object")
    return envelope


def _fields(obj, required, optional, name):
    if not isinstance(obj, dict):
        raise VerificationError(f"{name} must be an object")
    for field in required:
        if field not in obj:
            raise VerificationError(f"missing field: {field}" if name == "envelope"
                                    else f"missing field: {name}.{field}")
    unknown = sorted(set(obj) - set(required) - set(optional))
    if unknown:
        raise VerificationError(f"unknown field in {name}: {', '.join(unknown)}")


def _hash(value, name):
    if not isinstance(value, str) or not HASH.fullmatch(value):
        raise VerificationError(f"invalid SHA-256 value: {name}")


def _time(value, name) -> datetime:
    try:
        if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
            raise ValueError("expected ISO 8601 timestamp with timezone")
        if not value.endswith("Z"):
            offset = value[-6:]
            if int(offset[1:3]) > 23 or int(offset[4:6]) > 59:
                raise ValueError("invalid timezone offset")
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as e:
        raise VerificationError(f"invalid timestamp: {name}: {e}") from e


def _validate(envelope: dict, allow_expired: bool) -> bool:
    _fields(envelope, REQUIRED, OPTIONAL, "envelope")
    if envelope["schema_version"] != "1.0":
        raise VerificationError("unsupported schema")
    created = _time(envelope["timestamp_utc"], "timestamp_utc")
    if not isinstance(envelope["package_version"], str) or not envelope["package_version"]:
        raise VerificationError("invalid package_version")
    for field in ("manifest_sha256", "acceptance_sha256", "log_sha256"):
        _hash(envelope[field], field)
    prev = envelope.get("prev_envelope_sha256")
    if prev is not None:
        _hash(prev, "prev_envelope_sha256")
    if "hash_alg" in envelope and envelope["hash_alg"] != "sha256":
        raise VerificationError("unsupported hash algorithm")
    if envelope["verification_result"] != "pass":
        raise VerificationError("verification_result is not pass")

    expired = False
    if "policy_envelope" in envelope:
        policy = envelope["policy_envelope"]
        _fields(policy, ["purpose", "valid_until", "kill_conditions"], [], "policy_envelope")
        if not isinstance(policy["purpose"], str) or not policy["purpose"]:
            raise VerificationError("invalid policy_envelope.purpose")
        kills = policy["kill_conditions"]
        if not isinstance(kills, list) or any(not isinstance(k, str) for k in kills):
            raise VerificationError("invalid policy_envelope.kill_conditions")
        expiry = _time(policy["valid_until"], "policy_envelope.valid_until")
        expired = expiry <= datetime.now(timezone.utc)
        if expired and not allow_expired:
            raise VerificationError("envelope expired")

    signatures = envelope["signatures"]
    if not isinstance(signatures, list) or not signatures:
        raise VerificationError("signatures must be a non-empty array")
    for entry in signatures:
        _fields(entry, ["alg", "key_id", "sig"], [], "signature")
        if entry["alg"] != "ed25519":
            raise VerificationError(f"unsupported signature algorithm: {entry['alg']}")
        if not isinstance(entry["key_id"], str) or not entry["key_id"]:
            raise VerificationError("invalid signature key_id")
        if not isinstance(entry["sig"], str) or not SIGNATURE.fullmatch(entry["sig"]):
            raise VerificationError("invalid signature format")
    return expired


def _load_public_key(public_key_path):
    if not public_key_path:
        raise VerificationError("public key required (use --structural-only to skip)")
    try:
        with _open_regular(Path(public_key_path), nofollow=True) as f:
            st = os.fstat(f.fileno())
            if os.name == "posix" and stat.S_IMODE(st.st_mode) & 0o022:
                raise VerificationError("public key must not be writable by group or others")
            data = f.read(33)
        if len(data) != 32:
            raise VerificationError("public key must be a raw 32-byte Ed25519 key")
        return ed25519.Ed25519PublicKey.from_public_bytes(data)
    except VerificationError:
        raise
    except FileNotFoundError as e:
        raise VerificationError("public key required: public key file not found") from e
    except Exception as e:
        raise VerificationError(f"public key invalid: {e}") from e


def _check_signatures(envelope: dict, public_key) -> None:
    to_sign = {k: v for k, v in envelope.items() if k != "signatures"}
    digest = canonical_json(to_sign).encode("utf-8")
    try:
        for entry in envelope["signatures"]:
            public_key.verify(bytes.fromhex(entry["sig"]), digest)
    except InvalidSignature as e:
        raise VerificationError("signature invalid") from e


def _file_hash(path: Path) -> str:
    h = hashlib.sha256()
    with _open_regular(path) as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_envelope(path: Path, public_key_path: Path | None = None, structural_only: bool = False,
                    allow_expired: bool = False, manifest: Path | None = None,
                    acceptance: Path | None = None, log: Path | None = None,
                    previous: Path | None = None) -> int:
    try:
        envelope = _load_envelope(path)
        expired = _validate(envelope, allow_expired)

        public_key = None
        if not structural_only:
            public_key = _load_public_key(public_key_path)
            _check_signatures(envelope, public_key)

        for name, file_path in (("manifest", manifest), ("acceptance", acceptance), ("log", log)):
            if file_path is not None:
                try:
                    actual = _file_hash(file_path)
                except Exception as e:
                    raise VerificationError(f"{name} file could not be read: {e}") from e
                if actual != envelope[f"{name}_sha256"]:
                    raise VerificationError(f"{name} hash mismatch")

        prev_hash = envelope.get("prev_envelope_sha256")
        if prev_hash is not None and previous is None:
            raise VerificationError("previous envelope required: use --previous")
        if previous is not None:
            if prev_hash is None:
                raise VerificationError("chain mismatch: envelope has no previous envelope hash")
            try:
                prior = _load_envelope(previous)
                # A predecessor is historical evidence. Its expiry may have passed,
                # but its format and signature must still be valid.
                _validate(prior, allow_expired=True)
                if not structural_only:
                    _check_signatures(prior, public_key)
            except Exception as e:
                raise VerificationError(f"previous envelope invalid: {e}") from e
            if sha256_hex(canonical_json(prior).encode("utf-8")) != prev_hash:
                raise VerificationError("chain mismatch: previous envelope hash does not match")

        result = {
            "status": "pass",
            "envelope_sha256": sha256_hex(canonical_json(envelope).encode("utf-8")),
            "verification_result": envelope["verification_result"],
            "signature_verified": not structural_only,
            "chain_verified": previous is not None and not structural_only,
            "expired": expired,
        }
        print(json.dumps(result, indent=2))
        return 0
    except Exception as e:
        print(json.dumps({"status": "fail", "reason": str(e) or type(e).__name__}))
        return 1


def main():
    parser = argparse.ArgumentParser(description="Offline ImmuneOS envelope verifier", allow_abbrev=False)
    parser.add_argument("envelope", type=Path)
    parser.add_argument("public_key", type=Path, nargs="?")
    parser.add_argument("--structural-only", action="store_true",
                        help="check structure only; does not verify signatures")
    parser.add_argument("--allow-expired", action="store_true",
                        help="allow an expired envelope; all other checks still apply")
    parser.add_argument("--manifest", type=Path, help="check this manifest against the signed hash")
    parser.add_argument("--acceptance", type=Path, help="check this approval file against the signed hash")
    parser.add_argument("--log", type=Path, help="check this log against the signed hash")
    parser.add_argument("--previous", type=Path,
                        help="previous envelope; required when prev_envelope_sha256 is not null")
    args = parser.parse_args()
    return verify_envelope(args.envelope, args.public_key, args.structural_only,
                           args.allow_expired, args.manifest, args.acceptance, args.log,
                           previous=args.previous)


if __name__ == "__main__":
    sys.exit(main())
