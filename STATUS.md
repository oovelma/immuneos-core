# Status — What is proven today

This file maps public claims to the artefacts that currently support them.

| Claim | Supporting artefact |
|-------|----------------------|
| Offline, zero-network free base | No network imports in `tools/`; CI zero-network guard in `.github/workflows/ci.yml` |
| Fail-closed on missing or empty human gate | `tools/run_checkup.py` rejects missing/empty `ACCEPTANCE.txt` |
| Signed tamper-evident envelopes | `tools/run_checkup.py` signs; `tools/verify.py` verifies Ed25519 |
| 1-byte envelope tamper is caught | `tests/test_tamper_evident.py` |
| Stale pass artefacts are cleared | `run_checkup.py` clears `run-out/` at start and on failure |
| Extensible signature schema | `schema/envelope.schema.json` (`alg` is an enum, not a single constant) |
| Crypto-agility prepared | Schema enum includes future algs; `tools/signer.py` KeySigner interface; no experimental PQC deps |
| No DNSSEC / mDNS in free base | Zero network imports; docs explicitly state static allow-list only for any future paid LAN |

Quantitative badges (e.g. “0 bytes sent”, “100% fail-closed”) remain unpublished until the full local suite has been exercised on a real host and CI is green.
