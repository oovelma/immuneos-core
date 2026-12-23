# ImmuneOS Core (Single-Device Edition)

A free, Apache-2.0, offline-first security check-up and verification tool for a single device.

## Available now
You can clone this repository and run the following today:
- Offline single-device check-up CLI (`tools/run_checkup.py`)
- Human approval gate (`ACCEPTANCE.txt` required and non-empty)
- Signed canonical JSON envelopes (SHA-256 + Ed25519)
- Offline verifier (`tools/verify.py`)
- Basic tests and CI

UI panels (Check-up Status, Verification Panel, Envelope Viewer) are interface previews. The CLI is what is available today.

## What this does not claim yet
- It is not a real-time antivirus.
- It does not stop a local root attacker before a record is exported.
- It does not provide multi-device coordination or mesh features (those are on the private roadmap).

See `STATUS.md` for claim-to-artefact mapping and `ROADMAP.md` for what is next.

### Offline CLI Quick Start
```bash
pip install -r requirements.txt

# Create your human approval gate
echo "approved" > ACCEPTANCE.txt
echo '{"version":"0.1.0"}' > manifest.json

# Run a local check-up
python3 tools/run_checkup.py

# Verify an envelope offline
python3 tools/verify.py run-out/envelope.json ~/.immuneos-core/keys/device-local.pub

# Run basic tests
python3 -m unittest discover tests -v
```

### Envelope schema
Check-up records follow the JSON schema in `schema/envelope.schema.json`.
- Canonical form is used for signing.
- SHA-256 digests bind the manifest, acceptance file, and log.
- `signatures` array supports Ed25519 now and future post-quantum algorithms without format changes.

### Need more than one device?
Multi-device posture, historical archives, and mesh coordination are on the private roadmap.

---
*Quantitative badges remain unpublished until the local suite has been exercised on a real host.*
