# DNSSEC Cross-Zone NSEC / Wildcard Cache Poisoning — 2026-12-23

**Status:** Soft-watch only. ImmuneOS free base has zero network and does not use DNSSEC or mDNS for trust. This note is for operators who run the affected resolvers elsewhere.

## Summary
An attacker controlling a legitimately DNSSEC-signed child zone could cause vulnerable resolvers to return forged answers for nonexistent names in the parent zone, marked as authenticated (AD=1). No key theft or on-path position required. Aggressive NSEC synthesis was on by default.

## Affected and fixed versions
| Resolver | CVE | Fixed versions | Official advisory / download |
|----------|-----|----------------|------------------------------|
| BIND 9 | CVE-2026-11721 | 9.20.26, 9.21.24 (and 9.20.26-S1) | [ISC advisory](https://kb.isc.org/docs/cve-2026-11721)<br>[9.20.26](https://downloads.isc.org/isc/bind9/9.20.26)<br>[9.21.24](https://downloads.isc.org/isc/bind9/9.21.24) |
| Unbound | CVE-2026-44690 | 1.25.2 | [NLnet Labs advisory](https://www.nlnetlabs.nl/downloads/unbound/CVE-2026-44690.txt)<br>[Download 1.25.2](https://nlnetlabs.nl/downloads/unbound/unbound-1.25.2.tar.gz) |
| PowerDNS Recursor | CVE-2026-52688 | 5.2.12, 5.3.9, 5.4.4 | [PowerDNS advisory 2026-10](https://doc.powerdns.com/recursor/security-advisories/powerdns-advisory-2026-10.html) |
| Knot Resolver | (no CVE assigned) | 6.4.1 | [Release notes](https://github.com/CZ-NIC/knot-resolver/blob/v6.4.1/NEWS) |

No active exploitation reported at disclosure. No viable workarounds.

## Recommendation
Update any of the above resolvers you operate. Keep DNSSEC validation enabled. Flush relevant caches after upgrade if advised by the vendor.

ImmuneOS does not rely on these resolvers for its own envelope or device trust model.
