import json, sys, pathlib, datetime

bundle = pathlib.Path(sys.argv[1])
sem_path = bundle / "semgrep.json"
trivy_path = bundle / "trivy.json"
hdr_path = bundle / "headers.txt"

sem_count = 0
if sem_path.exists():
    try:
        data = json.loads(sem_path.read_text(errors="ignore"))
        sem_count = len(data.get("results", []))
    except Exception:
        sem_count = 0

vuln_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
secret_count = 0
if trivy_path.exists():
    try:
        tdata = json.loads(trivy_path.read_text(errors="ignore"))
        for res in tdata.get("Results", []):
            for v in res.get("Vulnerabilities", []) or []:
                sev = v.get("Severity", "").upper()
                if sev in vuln_counts:
                    vuln_counts[sev] += 1
            secret_count += len(res.get("Secrets", []) or [])
    except Exception:
        pass

headers_text = hdr_path.read_text(errors="ignore") if hdr_path.exists() else ""
required_headers = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Referrer-Policy",
]
hdr_lower = headers_text.lower()
missing_headers = [h for h in required_headers if h.lower() not in hdr_lower]

now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
md = f"""# ARTEX Executive Security Briefing

- **Generated:** {now}
- **Bundle:** `{bundle}`
- **Scope:** Authorized defensive audit (SAST, SCA, Secrets, HTTP Headers)

## Findings Summary
| Metric | Count | Priority |
| :--- | :---: | :--- |
| Semgrep (SAST) Findings | {sem_count} | P1/P2 |
| Trivy CRITICAL | {vuln_counts["CRITICAL"]} | P0 |
| Trivy HIGH | {vuln_counts["HIGH"]} | P0/P1 |
| Trivy MEDIUM | {vuln_counts["MEDIUM"]} | P1/P2 |
| Secrets Detected | {secret_count} | P0 |
| Missing Security Headers | {len(missing_headers)} | P1 |

## Missing HTTP Security Headers
{", ".join(f"`{h}`" for h in missing_headers) if missing_headers else "None detected"}

## Recommended Action Plan
- **P0 (Immediate):** Rotate exposed credentials, patch critical/high CVEs, enforce parameterized queries/auth checks.
- **P1 (Short-term):** Add missing HTTP security headers, pin dependencies, enable CI/CD security gates.
- **P2 (Governance):** Maintain SHA-256 audit bundles, periodic compliance reviews, and scope approval logs.
"""
(bundle / "EXECUTIVE_BRIEF.md").write_text(md)

rows = "\n".join(
    f"<tr><td>{k}</td><td>{v}</td></tr>"
    for k, v in [
        ("Semgrep (SAST)", sem_count),
        ("Trivy CRITICAL", vuln_counts["CRITICAL"]),
        ("Trivy HIGH", vuln_counts["HIGH"]),
        ("Trivy MEDIUM", vuln_counts["MEDIUM"]),
        ("Secrets Detected", secret_count),
        ("Missing Headers", len(missing_headers)),
    ]
)
html = f"""<!doctype html><html><head><meta charset="utf-8"><title>ARTEX Executive Brief</title>
<style>body{{font-family:system-ui,sans-serif;max-width:820px;margin:40px auto;padding:0 16px;color:#0f172a}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #cbd5e1;padding:10px;text-align:left}}
th{{background:#0f172a;color:#fff}}</style></head><body>
<h1>ARTEX Executive Security Briefing</h1>
<p><b>Bundle:</b> {bundle} | <b>Generated:</b> {now}</p>
<table><tr><th>Metric</th><th>Count</th></tr>{rows}</table>
<p><b>Missing Headers:</b> {", ".join(missing_headers) if missing_headers else "None"}</p>
</body></html>"""
(bundle / "EXECUTIVE_BRIEF.html").write_text(html)
print("[ARTEX] Generated EXECUTIVE_BRIEF.md and EXECUTIVE_BRIEF.html")
