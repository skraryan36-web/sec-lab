# OWASP Juice Shop Defensive Security Audit Report

- **Auditor:** Takib
- **Date:** 2026-12-20
- **Environment:** Windows WSL2 Ubuntu (Docker, Trivy, Semgrep)
- **Scope:** Local container (`http://localhost:3000`), image, extracted library (`juice-shop-lib`), and response headers
- **Authorization Note:** Conducted strictly inside an authorized local lab for defensive auditing, remediation planning, and public-interest portfolio documentation.


- **Target Image:** `bkimminich/juice-shop:latest`
- **Scanner:** Trivy (JSON & TXT archived in `~/sec-lab/scans/`)
- **Targets Scanned:** 7
- **Total Vulnerabilities:** 158
- **Total Secrets Detected:** 5

## Key Takeaways
1. Image-level SCA/secret scanning caught **158 vulnerabilities** and **5 secrets** that are not obvious from the UI alone.
2. Container scanning alone does **not** cover runtime logic flaws (such as Broken Access Control, SQLi, or XSS), which must be verified separately in authorized labs.

## Recommended Remediation
- Update vulnerable OS and Node.js dependencies and rebuild the image.
- Rotate or remove any exposed secrets/credentials and move configuration to environment variables or a secret manager.
- Enforce least privilege, input validation, and security headers at the application layer.

## Severity Breakdown
| Severity | Count |
| --- | --- |
| CRITICAL | 10 |
| HIGH | 51 |
| MEDIUM | 79 |
| LOW | 18 |

## Secret Findings Summary (5)
- `private-key`: `/juice-shop/build/lib/insecurity.js`, `/juice-shop/infrastructure/terraform/networking.tf`, `/juice-shop/lib/insecurity.ts`
- `jwt-token`: `/juice-shop/frontend/src/app/app.guard.spec.ts`, `/juice-shop/frontend/src/app/last-login-ip/last-login-ip.component.spec.ts`

## SAST Findings (Semgrep)
- **Rule:** `javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret`
- **Target:** `/home/takib/sec-lab/juice-shop-lib/insecurity.ts` (line 54)
- **Fix:** Move JWT signing secrets out of source code into environment variables or a secret manager, and rotate exposed keys.

## HTTP Header Check (localhost:3000)
- **Present:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Permissions-Policy: payment=(self)`, `Access-Control-Allow-Origin: *`
- **Missing / Review:** `Content-Security-Policy (CSP)`, `Strict-Transport-Security (HSTS)`, `Referrer-Policy`, `Cache-Control: public, max-age=0`, and wildcard CORS (`Access-Control-Allow-Origin: *`) in production
