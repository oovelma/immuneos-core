# Roadmap

## Available now (public Apache-2.0 base)
- Offline single-device check-up CLI
- Human approval gate (`ACCEPTANCE.txt`)
- Signed canonical JSON envelopes (SHA-256 + Ed25519)
- Offline verifier with expiry, file-hash and immediate previous-envelope checks
- Basic tests and CI
- Extensible signature schema and KeySigner interface (prepared for future algorithms and hardware keys)

## On the roadmap (single-device, still public track)
- Tighter UI integration with the existing customer-interface panels
- Optional hardware-backed key support (PKCS#11 / TPM) via the KeySigner interface
- Expanded local posture checks
- Automatic local history for successive check-up envelopes (manual linking with `--previous` is available now)

## Private / A-RA-V gated track
- Multi-device posture and historical envelope archives (Solo Pro v1: Signed Bundle Export/Import, up to 5 devices)
- Later: on-demand LAN pull with ephemeral mTLS + SPKI pinning
- NuN mesh-node coordination
- Advanced regenerative and biological-process features

Private-track work remains subject to human approval. No horizontal transfer of capabilities (HGT) is permitted without A-RA-V approval.

Cryptographic stance: Ed25519 + SHA-256 for envelopes today. Schema and signer are extensible. No DNSSEC or mDNS in the free base. Hybrid key exchange will be inherited from the TLS stack for any later LAN transport. Hybrid post-quantum signatures later when stable libraries land.

Public copy will not describe private-track items in the present tense.
