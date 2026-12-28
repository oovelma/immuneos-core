# Contributing to ImmuneOS Core

Thank you for your interest.

## Principles
- Offline-first and zero-telemetry by design.
- Fail-closed on any integrity mismatch.
- No network calls in the free single-device base.
- Human approval gate (`ACCEPTANCE.txt`) required before any check-up that produces a passing envelope.

## How to contribute
1. Fork the repository.
2. Create a branch for your change.
3. Keep changes small and focused.
4. Run the local tests:
   ```bash
   pip install -r requirements.txt
   python3 -m unittest discover -s tests -v
   ```
5. Open a pull request with a clear description.

## What we will not accept
- Any code that adds outbound network calls or telemetry to the free base.
- Changes that weaken fail-closed behaviour or remove the human gate.
- Trademark misuse in distribution or marketing of modified versions.

## Questions
Open an issue or contact the maintainers.
