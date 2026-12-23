# ImmuneOS Core — Single-Device Edition

A free, open-source security check-up for one machine.

## What it is
ImmuneOS Core is a small offline tool that runs on your own computer, checks a few important things, and gives you a clear pass, warning, or fail result. It also creates a signed digital receipt so you (or anyone you trust) can later prove the result has not been changed.

It is not an antivirus. It is not a cloud security product. It does not watch your machine in the background. You run it when you want to.

## What you get
- A plain-English status of your machine after a short local check-up.
- An independent verification step that stops immediately if the tool or your approval file has been altered.
- A read-only view of the exact limits of the check-up you just ran (what it was allowed to look at and when it expires).
- A local log you can copy or save. Nothing is uploaded.
- A small signed file (an “envelope”) that locks the result, your approval, and the software version together.

## Why it is different
Most open-source security tools are built for continuous monitoring or for teams managing many machines. They usually send data somewhere or run as a background service.

ImmuneOS Core is deliberately smaller:
- It works with the internet unplugged.
- It does not phone home.
- It does not change anything unless you explicitly allow it.
- It stops cleanly if anything looks wrong instead of continuing with a partial result.
- You can read the code (Apache-2.0 licence).

## How it compares
| | ImmuneOS Core | Typical open EDR / SIEM (Wazuh, Rustinel, etc.) | osquery |
|---|---------------|--------------------------------------------------|----------|
| When it runs | Only when you start it | Continuously | Continuously or on schedule |
| Network | None | Usually sends data to a server | Optional |
| Output | Signed local receipt | Alerts and dashboards | Query results |
| Best for | One person, one machine, offline proof | Teams monitoring many systems | Inventory and hunting |

## Who it is for
- Individuals who want a simple, inspectable check-up on a single computer.
- People who prefer tools that stay offline and do not require an account.
- Anyone who wants a verifiable local record rather than a cloud dashboard.

Multi-device views, historical archives, and mesh coordination are available in the paid edition.

## Get started
Clone the repository, install the one dependency, create a short approval file, and run the check-up. Full instructions are in the README.

https://github.com/oovelma/immuneos-core

---
*ImmuneOS Core is the free single-device base of AegisNet ImmuneOS. It is intentionally limited so the free version stays simple, offline, and under your control.*
