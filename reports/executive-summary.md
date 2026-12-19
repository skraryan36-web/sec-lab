# Executive Summary — OWASP Juice Shop Defensive Audit

- **Environment:** Authorized local lab (`localhost:3000`) in WSL2 Ubuntu (`sec-lab`).
- **Scope:** SCA (Trivy), Secret checks, SAST (Semgrep), and HTTP header review.
- **Top Risk Priorities:**
  - **P0:** Hardcoded secrets, SQL/NoSQL injection, and broken authentication.
  - **P1:** Missing security headers, permissive CORS, and outdated dependencies.
  - **P2:** Verbose error messages and logging hygiene.
- **Governance & Ethics:** Defensive educational audit only; no unauthorized scanning against public or government infrastructure.
