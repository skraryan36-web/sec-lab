# OWASP Juice Shop Security Audit Lab

- **Environment:** Windows WSL2 Ubuntu, Docker, Trivy, Semgrep
- **Scope:** Local lab container (`localhost:3000`), container image, and extracted library source (`juice-shop-lib`)
- **Artifacts:**
  - `scans/`: Trivy and Semgrep JSON/TXT outputs
  - `reports/juice-shop-audit.md`: Consolidated SCA, Secret, and SAST report
- **Note:** Conducted strictly in a local authorized lab environment.

## Reports
- `reports/juice-shop-audit.md`: Full technical SCA, Secret, SAST, and HTTP header audit
- `reports/executive-summary.md`: Concise stakeholder overview

## Stakeholder Briefing Notes
- **Risk Prioritization:** P0 (Immediate fix), P1 (Short-term patch), P2 (Hardening).
- **Reproducibility:** Reports are stored under `reports/juice-shop-audit.md` and `reports/executive-summary.md`.
- **Ethics Notice:** All testing is restricted to authorized local containers.
