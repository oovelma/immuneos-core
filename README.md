# ImmuneOS Core (Single-Device Edition)

A free, Apache-2.0, offline command-line tool that records a signed check-up on a single device.

## Available now
- Offline single-device check-up CLI (`tools/run_checkup.py`). It checks that `ACCEPTANCE.txt` is present and non-empty and that `manifest.json` contains a JSON object, then signs hashes of those files and a local log. It does not scan the device for malware or other security problems.
- Human approval gate: create `ACCEPTANCE.txt` yourself to approve a check-up.
- Signed canonical JSON envelopes (SHA-256 + Ed25519), valid for 24 hours.
- Offline verifier (`tools/verify.py`), including checks for expiry, bound files and the link to an immediately preceding envelope.
- Unit tests and CI.

UI panels (Check-up Status, Verification Panel, Envelope Viewer) are interface previews. The CLI is what is available today.

## What this does not claim yet
- It is not a real-time antivirus.
- It does not stop a local root attacker before a record is exported.
- It does not provide multi-device coordination or mesh features (those are on the private roadmap).
- The check-up does not keep a history automatically. By default each run creates an unchained envelope. You can optionally link a run to a previous envelope that you saved yourself.

## Offline CLI Quick Start
Use Linux or macOS with Python 3.10 or later. Key permission checks rely on POSIX file permissions.

Install dependencies while online, from the repository directory:
```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

The remaining commands work offline. Use a separate temporary directory so the check-up does not remove existing output or use your normal signing key:
```bash
REPO="$PWD"
WORK="$(mktemp -d)"
cd "$WORK"
export HOME="$WORK/home"
mkdir -p "$HOME"

# Create your human approval gate and manifest
echo "approved" > ACCEPTANCE.txt
echo '{"version":"0.1.0"}' > manifest.json

# Run a local check-up
python3 "$REPO/tools/run_checkup.py"

# Verify the envelope and all three files it records
python3 "$REPO/tools/verify.py" run-out/envelope.json "$HOME/.immuneos-core/keys/device-local.pub" \
  --manifest manifest.json --acceptance ACCEPTANCE.txt --log run-out/checkup.log

# Run the full test suite
cd "$REPO"
python3 -m unittest discover -s tests -v
```

Changing `HOME` affects the current shell. Close that shell or restore your original `HOME` afterwards. For normal use, run the same commands from your chosen working directory without changing `HOME`; keys are then stored in `~/.immuneos-core/keys/`.

**Warning:** each check-up deletes the current directory's `run-out/` folder and recreates it. Copy anything you want to keep before running it again.

## Linking two check-ups
Run these commands in the same working directory as the quick start, with the same `HOME`. Save the first envelope outside `run-out/` before starting the second check-up.

```bash
# First check-up: no previous envelope
python3 "$REPO/tools/run_checkup.py"
cp run-out/envelope.json first-envelope.json

# Second check-up: link to the saved first envelope
python3 "$REPO/tools/run_checkup.py" --previous first-envelope.json

# Verify the second envelope and its link to the first
python3 "$REPO/tools/verify.py" run-out/envelope.json "$HOME/.immuneos-core/keys/device-local.pub" \
  --previous first-envelope.json \
  --manifest manifest.json --acceptance ACCEPTANCE.txt --log run-out/checkup.log
```

Without `--previous`, the check-up writes `"prev_envelope_sha256": null`. With it, the new signed envelope contains the SHA-256 of the previous envelope's canonical JSON, including its signatures. The check-up fails and clears `run-out/` if the previous file is missing, unreadable, malformed, or fails signature verification. If you point directly to a previous envelope inside `run-out/`, the command refuses to run and leaves that folder unchanged, so you can copy the file elsewhere.

## Verifier command
```text
python3 tools/verify.py ENVELOPE [PUBLIC_KEY] [--manifest PATH] [--acceptance PATH]
                        [--log PATH] [--previous PATH] [--structural-only] [--allow-expired]
```

| Exit code | Meaning |
|-----------|---------|
| 0 | The requested verification passed. |
| 1 | Verification failed. The JSON output gives the reason. |
| 2 | Invalid command-line usage. |

- The public key must be a raw 32-byte Ed25519 key that you trust. It must not be a symbolic link or writable by group or others. The verifier does not decide whether a supplied key belongs to a trusted device.
- `--manifest`, `--acceptance` and `--log` are optional. If you supply one, that file must exist and match its signed hash. Without these options, only the envelope itself is checked.
- `--previous` supplies the immediately preceding envelope. It is required if `prev_envelope_sha256` is not null. The link is the SHA-256 of the previous envelope's canonical JSON, including its signatures. The previous envelope must have a valid signature from the same key. It may itself have expired, because it is a historical record. Only one link is checked.
- `--allow-expired` permits an expired envelope for inspection. All other checks still apply, and the output reports `"expired": true`.
- `--structural-only` checks structure without verifying signatures. It can exit with 0 and reports `"signature_verified": false`. Do not use it to decide whether to trust an envelope.
- Automated callers should require exit code 0, `"status": "pass"` and `"signature_verified": true`.

## Keys
All key-generation paths create private keys with permissions `0600`. Existing private keys with any other permissions are rejected, as are symbolic links and mismatched public keys. Existing keys are never overwritten by key generation. If an existing private key has unsafe permissions, treat it as potentially exposed and decide whether to replace it before changing its permissions.

## Envelope schema
Check-up records follow `schema/envelope.schema.json`. The verifier enforces this schema without an additional dependency and rejects unknown fields.
- The signed form is UTF-8 JSON with sorted keys and no extra whitespace. Files may be pretty-printed because the verifier computes this form before checking the signature. This is the project's existing JSON format; it is not a complete implementation of RFC 8785.
- Duplicate JSON keys, non-finite numbers and invalid UTF-8 are rejected.
- SHA-256 digests bind the manifest, acceptance file and log.
- Only Ed25519 signatures are verified today. The schema lists other algorithms for possible future use, but envelopes containing those algorithms are currently rejected.
- The schema still allows older envelopes to omit `policy_envelope`. Such an envelope has no expiry time. All envelopes produced by the current tools include one.
- `examples/sample-envelope.json` is an unsigned, expired illustration and will fail verification.

## Need more than one device?
Multi-device posture, historical archives, and mesh coordination are on the private roadmap.

See `STATUS.md` for claim-to-artefact mapping and `ROADMAP.md` for what is next.

---
*Quantitative badges remain unpublished until the local suite has been exercised on a real host.*
