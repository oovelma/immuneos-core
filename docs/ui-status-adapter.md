# UI Status Adapter Notes

The free base emits `run-out/status.json` and `run-out/envelope.json`.

## Mapping to aegisnet2 customer-interface components

### CheckupStatus
- `version` ← package_version
- `localHash` ← short manifest_sha256
- `manifestMatch` ← true on successful verify
- `acceptancePresent` ← true when gate file non-empty
- `acceptanceHash` ← short acceptance_sha256
- `lastRun` ← timestamp_utc
- `lastResult` ← "completed" | "aborted" | "not-run"

### VerificationPanel
- `lastResult` ← "pass" | "fail" | "not-run"
- `lastChecked` ← timestamp_utc

### EnvelopeViewer (current-run only)
- Single object with `id`, `purpose`, `validUntil`, `killConditions`
- No history array in the free base

### LogExport
- Local path + sha256 of checkup.log

A thin adapter can be added in the UI layer or as a small Python helper if the shapes need exact prop matching. The free base deliberately keeps its own output minimal.
