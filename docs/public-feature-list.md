# ImmuneOS Core — Public Feature List (One-Device Edition)

## What the command-line tool does now
- Checks that you created a non-empty `ACCEPTANCE.txt` approval file and that `manifest.json` contains a JSON object.
- Creates a local log and a signed record containing hashes of the approval file, manifest and log.
- Verifies the signature, the record format and its expiry time offline.
- Optionally compares the approval file, manifest and log with the signed hashes, or checks a link to a previous envelope.
- Writes `run-out/status.json`, `run-out/envelope.json` and `run-out/checkup.log`. You can copy these files yourself.

## Limits
- No cloud account, tracking or background network activity.
- The check-up does not scan the device or verify the tool itself.
- Each check-up replaces the previous `run-out/` folder. There is no built-in history.
- Graphical interface panels are previews.

## Proof points (to be measured once the local runner is exercised)
- 0 bytes sent off-device during normal use.
- 100% fail-closed on tamper.
- 0 silent background changes.
- Reproducible local results.

Multi-device dashboards, historical archives, and mesh coordination are planned for the private track.
