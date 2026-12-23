# ImmuneOS Solo Pro — v1 Scope (Locked 2026-12-23)

Approved by operator. Drafted by Velma Team.

## Free base remains (immuneos-core, Apache-2.0)
- Single-device offline check-up CLI
- Human approval gate (ACCEPTANCE.txt)
- Signed canonical JSON envelopes (SHA-256 + Ed25519)
- Offline verifier
- Current-run envelope viewer and plain log export
- Core fail-closed invariants

## Pro v1 (private track)
Indicative band: ~£9–£15/mo or ~£90–£150/yr.

1. Up to 5 devices via Signed Bundle Export/Import (local multi-device posture view, no cloud account).
2. Envelope history and semantic diffs (local archive, chain verification, plain-English change summaries).
3. Signed Audit Export Pack (tamper-evident bundle).
4. Scheduled local check-ups (OS-native templates, still gated by ACCEPTANCE.txt).

## Diff rules
- Verify both envelopes first (fail closed).
- Check prev_envelope_sha256 chain; surface chain_gap if missing.
- Semantic categories: Critical/drift, Operational, suppressed noise.
- Machine-readable diff.json + short plain summary.

## Sync model
- Preferred: Signed Bundle Export/Import (USB, local share, user-chosen folder).
- Later: on-demand local LAN pull from allow-listed keys.
- Rejected for v1: hosted cloud relay.
- Rules: human approval + key fingerprint pinning; read-only aggregation only; no remote commands, no policy push, no HGT.

## Still held back
- Live multi-node NuN mesh coordination
- Cross-node policy baselines
- HGT
- Hosted fleet dashboards

## Trust notes
- First-time device enrolment requires human confirmation of public-key fingerprint.
- Order by chain first; flag large timestamp jumps.
- Missing runs always surface as chain_gap.
- Import never alters local policies, keys, or binaries.
