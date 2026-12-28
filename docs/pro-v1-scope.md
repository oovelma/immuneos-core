# ImmuneOS Solo Pro — v1 Scope (Locked 2026-12-23)

Approved by operator. Drafted by Velma Team. Updated 2026-12-23 with crypto stance.
Implementation skeleton now lives in the private repository `oovelma/immuneos-pro`.

## Free base remains (immuneos-core, Apache-2.0)
- Single-device offline check-up CLI
- Human approval gate (ACCEPTANCE.txt)
- Signed canonical JSON envelopes (SHA-256 + Ed25519)
- Offline verifier
- Current-run status JSON and plain log file (graphical viewer is a preview)
- Core fail-closed invariants
- Zero network. No DNSSEC, no mDNS, no PKI, no experimental PQC dependencies.

## Pro v1 (private track — oovelma/immuneos-pro)
Indicative band: ~£9–£15/mo or ~£90–£150/yr.

1. Up to 5 devices via Signed Bundle Export/Import (local multi-device posture view, no cloud account).
2. Envelope history and semantic diffs (local archive, chain verification, plain-English change summaries).
3. Signed Audit Export Pack (tamper-evident bundle).
4. Scheduled local check-ups (OS-native templates, still gated by ACCEPTANCE.txt).

Skeleton modules (`pro/bundle.py`, `pro/diff.py`, `pro/audit.py`, scheduler templates) are present. Full integration with immuneos-core verify.py and production tests remain for the next iteration.

## Diff rules
- Verify both envelopes first (fail closed).
- Check prev_envelope_sha256 chain; surface chain_gap if missing.
- Semantic categories: Critical/drift, Operational, suppressed noise.
- Machine-readable diff.json + short plain summary.

## Sync model
- Preferred: Signed Bundle Export/Import (USB, local share, user-chosen folder).
- Later (v1.1): on-demand local LAN pull from allow-listed keys.
- Rejected for v1: hosted cloud relay.
- Rules: human approval + key fingerprint pinning; read-only aggregation only; no remote commands, no policy push, no HGT.

## Cryptographic stance (2026-12-23)
- **Envelopes (free base + Pro v1):** SHA-256 + Ed25519. Schema already extensible (`signatures[]` with enum including future algs). KeySigner interface present for hardware later.
- **Discovery:** Static allow-list + out-of-band public-key fingerprint / SPKI pinning only. mDNS (if ever added) is an untrusted IP hint only. No DNSSEC-signed mDNS.
- **Transport (later LAN):** Ephemeral local mTLS with SPKI pinning of existing Ed25519 device keys. Inherit hybrid key exchange (e.g. X25519MLKEM768) from TLS 1.3 / OS stack. No private PKI for Solo Pro (up to 5 devices). Reserve offline private PKI for larger Team/Enterprise tiers.
- **PQC:** Crypto-agility now. Observe hybrid ML-DSA; add as hybrid signature later once stable in mainstream libraries. Do not ship experimental PQC bindings in the free base.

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
