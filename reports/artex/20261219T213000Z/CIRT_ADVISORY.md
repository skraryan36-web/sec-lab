# ARTEX BGD e-GOV CIRT Ready Advisory & Triage

- **Generated:** 2026-12-19 21:30:15 UTC
- **Bundle:** `reports/artex/20261219T213000Z`
- **Defanged Target:** `hxxps://educatioonboardresults[.]bd/robot[.]php`
- **Composite Risk Score:** **52/100 (HIGH)**
- **Scope Policy:** Authorized / Defensive Verification Only

## Executive Posture
| Domain | Status / Count | Action SLA |
| :--- | :---: | :--- |
| Secrets Detected | 1 | P0 (Immediate) |
| SCA Vulnerabilities | 0 | P0/P1 |
| SAST Findings | 1 | P1/P2 |
| Missing Security Headers | 3 | P1 |
| CORS Wildcard (`*`) | YES | P1 |
| Cookie Flag Issues | 0 | P1 |

## TLS & Transport Snapshot
- **Scheme/Port:** `https:443`
- **TLS Version:** `TLSv1.3`
- **Certificate Expiry:** `Feb 28 10:27:43 2027 GMT`
- **Notes:** `None`

## Missing HTTP Security Headers
`content-security-policy`, `strict-transport-security`, `referrer-policy`

## Findings (Redacted)
- **[MEDIUM/P2]** `SEM-python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected` (semgrep) on `artex/cirt_engine.py`:55: Detected a dynamic value being used with urllib. urllib supports 'file://' schemes, so a dynamic value controlled by a malicious actor may allow them to read arbitrary files. Audit uses of urllib calls to ensure user data cannot control the URLs, or consider using the 'requests' library instead.
- **[HIGH/P0]** `private-key` (trivy) on `juice-shop-lib/insecurity.ts`:21: Asymmetric Private Key

## Chain-of-Custody Checksums (SHA-256)
- `SHA256SUMS.txt`: `383432b545a392c828a7ffaaf7e5488a1d950a67e723f8f76ce942cb9c1c0f01`
- `findings.json`: `b974d43c8bd160e24d2b246f8dfbe70f0ca596c0e84fcd103faa779e29ddfc22`
- `findings.sarif`: `11c93489552b2910989066d946ccdd38d11d43db04cb054ca819a9a6ed3d9450`
- `headers.txt`: `270861e65e5360fa4cf9492e0b95e7f5da220897ed06040309ece42a93f6085a`
- `manifest.md`: `c379b18573002c0e955c6cc1d3b94c2a02ac7f3fd1cfd587b3e4e96d1c18f457`
- `semgrep.json`: `ad1b219a0fffc9bb3e33f9886f210bb780880017c7b09e0d69ea7c822dbcc5f0`
- `trivy.json`: `a245886a8d2640856c86929c83f924a1f654cbb8f2dcc1c5df4f12bf3d9727e6`
