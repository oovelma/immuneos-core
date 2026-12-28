# Status — What is implemented today

This file maps public claims to the artefacts that support them. Run `python3 -m unittest discover -s tests -v` to check the current checkout.

| Claim | Supporting artefact |
|-------|----------------------|
| Offline, zero-network free base | No network imports in `tools/` or `tests/`; import check in `tests/test_fail_closed.py`, run by both CI workflows |
| Fail-closed on missing or empty human gate | `tools/run_checkup.py` and the demo command `tools/generate_envelope.py` reject missing/empty `ACCEPTANCE.txt` |
| Signed tamper-evident envelopes | `tools/run_checkup.py` signs with `LocalFileSigner`; `tools/verify.py` verifies Ed25519, schema, expiry and any supplied file hashes |
| Optional chain verification | `tools/verify.py --previous` checks the immediately preceding envelope; the free check-up creates unchained envelopes by default and can link to a saved envelope with `tools/run_checkup.py --previous` |
| Private key permissions | `tools/keys.py` creates private keys as `0600` and rejects existing keys with different permissions |
| Tamper and failure cases tested | `tests/test_tamper_evident.py`, `tests/test_fail_closed.py`; tests use temporary home directories |
| Stale pass artefacts are cleared | `run_checkup.py` clears `run-out/` at start and on failure |
| Crypto-agility prepared | `schema/envelope.schema.json` lists future algorithms; `tools/signer.py` defines the KeySigner interface. Only Ed25519 is implemented |
| No DNSSEC / mDNS in free base | No network imports; docs describe any future paid LAN separately |

The check-up only checks the approval file and manifest format and records their hashes. It does not inspect the wider security of the device.

Quantitative badges (e.g. “0 bytes sent”, “100% fail-closed”) remain unpublished until the full local suite has been exercised on a real host and CI is green.

## Windows CI

CI currently runs on `ubuntu-latest` only. A `windows-latest` CI job is intentionally not added yet. It should be added only after the operator has completed a passing Windows checklist, so that CI does not claim Windows coverage before it has been checked.
