# ARTEX BGD e-GOV CIRT Ready Advisory & Triage

- **Generated:** 2026-12-19 21:14:34 UTC
- **Bundle:** `reports/artex/20261219T205219Z`
- **Defanged Target:** `hxxp://localhost:3000`
- **Composite Risk Score:** **44/100 (MEDIUM)**
- **Scope Policy:** Authorized / Defensive Verification Only

## Executive Posture
| Domain | Status / Count | Action SLA |
| :--- | :---: | :--- |
| Secrets Detected | 1 | P0 (Immediate) |
| SCA Vulnerabilities | 0 | P0/P1 |
| SAST Findings | 0 | P1/P2 |
| Missing Security Headers | 3 | P1 |
| CORS Wildcard (`*`) | YES | P1 |
| Cookie Flag Issues | 0 | P1 |

## TLS & Transport Snapshot
- **Scheme/Port:** `http:3000`
- **TLS Version:** `N/A (non-HTTPS or local)`
- **Certificate Expiry:** `N/A`
- **Notes:** `None`

## Missing HTTP Security Headers
`content-security-policy`, `strict-transport-security`, `referrer-policy`

## Findings (Redacted)
- **[HIGH/P0]** `private-key` (trivy) on `juice-shop-lib/insecurity.ts`:21: Asymmetric Private Key

## Chain-of-Custody Checksums (SHA-256)
- `CIRT_TRIAGE.md`: `b645e8ea37c612cde6c67539da527e09a4efcbd41e60a67d5de9325c35f406c4`
- `EXECUTIVE_BRIEF.html`: `ae75bb257dedf0d6c1d6fe24479388c2672a3ae40c83c5d2435a776342e66a30`
- `EXECUTIVE_BRIEF.md`: `bcf62afecd2013de3b61d7960543f53a14e9726de3a2079af269de8216c37245`
- `SHA256SUMS.txt`: `f2cfdb2178f8c43e192418fcd42a388d6f67ddf4ed788f3fa6077724bbaa5756`
- `findings.json`: `a77a4b9b9123b241652a3c2a10be80e0ec60d499c584662701b11d409f4cb5c8`
- `findings.sarif`: `f1b18508efb5fa11e77b83531165cc38c66343227d5e8779ed17edfa5e6021a9`
- `headers.txt`: `3d5f5389d37457c1ea7f158a1385620b6e7dacff3463767c2c82a26bb4ad5fdd`
- `manifest.md`: `a066966cd7360e17946f95b602afb791c93ccf7891c93a09df16ec4a8d0d1f7a`
- `semgrep.json`: `2804fb409df9617706e34fbb1ca886f1bb172377b8360f44e611ac4c7bc5b8e7`
- `trivy.json`: `7947ebe531936ec7418c656c82933cd033d2af544105f5399ff51f9fc3adc993`
