# ImmuneOS Core — Single-Device Edition

A free, open-source security check-up for one machine.

## What it is
ImmuneOS Core is a small offline command-line tool that runs on your own computer. It checks for your approval file and a valid manifest, then creates a signed digital receipt containing their hashes and the hash of a local log. Anyone with your trusted public key can check whether that receipt has changed.

It is not an antivirus. It is not a cloud security product. It does not watch your machine in the background. It does not scan your device for security problems. You run it when you want to.

## Available now
- Offline single-device check-up you can run from the command line
- Human approval gate before a passing result
- Signed local receipt (SHA-256 + Ed25519)
- Offline verification that fails closed on tampering
- Open source under Apache-2.0

## On the roadmap
- Tighter integration with local interface panels
- Optional hardware-backed keys
- Multi-device and mesh features (private track, not in this free base)

## Why it is different
Most open-source security tools are built for continuous monitoring or for teams managing many machines. ImmuneOS Core is deliberately smaller: it works offline, does not phone home, requires your explicit approval, and stops cleanly if anything looks wrong.

## Get started
https://github.com/oovelma/immuneos-core

---
*The free base is intentionally limited so what you can download today matches what we describe in public.*
