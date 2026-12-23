# ImmuneOS Core (Single-Device Edition)

A free, Apache-2.0, offline-first security check-up and verification tool for a single device.

### What’s included
- **Offline Check-up Status:** Run an on-demand security check-up on your machine and view a clear pass, warning, or fail summary alongside a plain local checklist of what to fix.
- **Independent Verification Panel:** Checks package integrity and your local security baseline before anything runs. Any mismatch halts execution immediately with no partial changes.
- **Current-Run Policy Envelope Viewer:** Read-only view of the exact scope, expiry, and stop conditions for your latest check-up. The interface cannot create or expand permissions.
- **Local Log Export:** Copy your check-up log or download it as a plain text file that stays on your computer. Nothing is uploaded automatically.

### Built-in security guarantees
- **Zero outbound telemetry:** Works with the network disconnected. No cloud account, no tracking, and no background phone-home.
- **Fail-closed integrity:** If a manifest, hash, or approval file is missing or altered, the check-up aborts cleanly rather than running compromised checks.
- **Explicit human control:** No silent updates, no hidden background tweaks, and no system changes without your out-of-band approval file.
- **Reproducible, tamper-evident records:** Identical machine state produces the same verifiable local record, structured to support modern and post-quantum signing standards.
- **Open to audit:** Licensed under Apache-2.0 so you, or anyone you trust, can inspect the exact code running on your machine.

### Offline CLI Quick Start
```bash
pip install -r requirements.txt

# Create your human approval gate
echo "approved" > ACCEPTANCE.txt
echo '{"version":"0.1.0"}' > manifest.json

# Run a local check-up
python3 tools/run_checkup.py

# Verify an envelope offline
python3 tools/verify.py run-out/envelope.json /path/to/public.key

# Run basic tests
python3 -m unittest discover tests -v
```

### Envelope schema
Check-up records follow the JSON schema in `schema/envelope.schema.json`.
- Canonical form (sorted keys) is used for signing.
- SHA-256 digests bind the manifest, acceptance file, and log.
- `signatures` array supports Ed25519 now and future post-quantum algorithms without format changes.
- `prev_envelope_sha256` provides simple chain continuity on a single device.

See `examples/sample-envelope.json` for a worked example.

### Need more than one device?
`immuneos-core` is built for one local machine. Multi-device posture dashboards, historical envelope archives and diffs, signed audit export packs, and multi-node coordination are provided in the paid edition.

---
*Quantitative test badges (e.g. zero outbound packets, 100% fail-closed on tamper) will be added once the local runner and offline test suite are fully exercised.*
