import datetime, hashlib, json, pathlib, re, ssl, sys, urllib.parse, urllib.request

def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def redact_text(text: str) -> str:
    rules = [
        (r"github_pat_[A-Za-z0-9_]+", "[REDACTED_GH_PAT]"),
        (r"ghp_[A-Za-z0-9]+", "[REDACTED_GHP]"),
        (r"AIza[0-9A-Za-z\-_]+", "[REDACTED_GCP_KEY]"),
        (r"sk_(live|test)_[A-Za-z0-9]+", "[REDACTED_STRIPE_KEY]"),
        (r"(?i)(api[_-]?key|secret|token|password|authorization)\s*[:=]\s*['\"]?[^'\"\s,;]+", r"\1=[REDACTED]"),
    ]
    for pat, rep in rules:
        text = re.sub(pat, rep, text)
    return text

def defang_url(url: str) -> str:
    return url.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")

def parse_headers(raw: str) -> dict:
    headers = {}
    for line in raw.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers

def probe_tls_and_headers(target_url: str, headers_file: pathlib.Path) -> dict:
    parsed = urllib.parse.urlparse(target_url)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    tls_info = {"scheme": parsed.scheme, "host": host, "port": port, "tls_version": None, "cert_subject": None, "cert_not_after": None, "error": None}

    if parsed.scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(__import__("socket").create_connection((host, port), timeout=5), server_hostname=host) as s:
                tls_info["tls_version"] = s.version()
                cert = s.getpeercert()
                tls_info["cert_not_after"] = cert.get("notAfter")
                subj = cert.get("subject", [])
                tls_info["cert_subject"] = ", ".join("=".join(x) for rdn in subj for x in rdn)
        except Exception as e:
            tls_info["error"] = str(e)

    raw_headers = headers_file.read_text(errors="ignore") if headers_file.exists() else ""
    if not raw_headers and parsed.scheme in ("http", "https"):
        try:
            req = urllib.request.Request(target_url, method="HEAD")
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw_headers = f"HTTP/1.1 {resp.status} {resp.reason}\n" + "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                headers_file.write_text(raw_headers + "\n")
        except Exception as e:
            tls_info["error"] = (tls_info["error"] + "; " if tls_info["error"] else "") + str(e)

    hmap = parse_headers(raw_headers)
    required = [
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
    ]
    missing = [h for h in required if h not in hmap]
    cors_wildcard = hmap.get("access-control-allow-origin") == "*"

    cookie_issues = []
    for line in raw_headers.splitlines():
        if line.lower().startswith("set-cookie:"):
            low = line.lower()
            for flag in ("httponly", "samesite"):
                if flag not in low:
                    cookie_issues.append(f"Missing {flag} on Set-Cookie")
            if parsed.scheme == "https" and "secure" not in low:
                cookie_issues.append("Missing Secure flag on HTTPS Set-Cookie")

    return {
        "tls": tls_info,
        "missing_headers": missing,
        "cors_wildcard": cors_wildcard,
        "cookie_issues": cookie_issues,
        "raw_headers_redacted": redact_text(raw_headers),
    }

def load_findings(bundle: pathlib.Path) -> list:
    findings = []

    sem_file = bundle / "semgrep.json"
    if sem_file.exists():
        try:
            data = json.loads(sem_file.read_text(errors="ignore"))
            for r in data.get("results", []):
                sev = (r.get("extra", {}).get("severity") or "MEDIUM").upper()
                findings.append({
                    "id": f"SEM-{r.get('check_id', 'rule')}",
                    "engine": "semgrep",
                    "category": "SAST",
                    "severity": sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM",
                    "target": r.get("path", "unknown"),
                    "line": r.get("start", {}).get("line"),
                    "message": redact_text(r.get("extra", {}).get("message", "Code pattern match")),
                    "sla": "P1" if sev in ("CRITICAL", "HIGH") else "P2",
                })
        except Exception as e:
            findings.append({"id": "SEM-PARSE", "engine": "semgrep", "category": "SYSTEM", "severity": "LOW", "target": "semgrep.json", "line": None, "message": str(e), "sla": "P2"})

    trivy_file = bundle / "trivy.json"
    if trivy_file.exists():
        try:
            data = json.loads(trivy_file.read_text(errors="ignore"))
            for res in data.get("Results", []):
                target = res.get("Target", "unknown")
                for v in res.get("Vulnerabilities", []) or []:
                    sev = (v.get("Severity") or "MEDIUM").upper()
                    findings.append({
                        "id": v.get("VulnerabilityID", "CVE"),
                        "engine": "trivy",
                        "category": "SCA",
                        "severity": sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM",
                        "target": target,
                        "line": None,
                        "message": redact_text(v.get("Title") or v.get("Description") or "Dependency vulnerability"),
                        "sla": "P0" if sev == "CRITICAL" else ("P1" if sev == "HIGH" else "P2"),
                    })
                for s in res.get("Secrets", []) or []:
                    sev = (s.get("Severity") or "HIGH").upper()
                    findings.append({
                        "id": s.get("RuleID", "SECRET"),
                        "engine": "trivy",
                        "category": "SECRET",
                        "severity": sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "HIGH",
                        "target": target,
                        "line": s.get("StartLine"),
                        "message": redact_text(s.get("Title") or "Potential hardcoded credential/secret"),
                        "sla": "P0",
                    })
        except Exception as e:
            findings.append({"id": "TRIVY-PARSE", "engine": "trivy", "category": "SYSTEM", "severity": "LOW", "target": "trivy.json", "line": None, "message": str(e), "sla": "P2"})

    return findings

def compute_risk(findings: list, posture: dict) -> tuple[int, str]:
    weights = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 8, "LOW": 2}
    score = sum(weights.get(f["severity"], 5) for f in findings)
    score += len(posture["missing_headers"]) * 4
    score += 12 if posture["cors_wildcard"] else 0
    score += len(posture["cookie_issues"]) * 6
    score = min(100, score)
    if score >= 75:
        rating = "CRITICAL"
    elif score >= 45:
        rating = "HIGH"
    elif score >= 20:
        rating = "MEDIUM"
    else:
        rating = "LOW"
    return score, rating

def to_sarif(findings: list, bundle_name: str) -> dict:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = []
    for f in findings:
        loc = {
            "physicalLocation": {
                "artifactLocation": {"uri": f["target"]},
                **({"region": {"startLine": int(f["line"])}} if f.get("line") else {}),
            }
        }
        results.append({
            "ruleId": f["id"],
            "level": level_map.get(f["severity"], "warning"),
            "message": {"text": f"[{f['category']}/{f['sla']}] {f['message']}"},
            "locations": [loc],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ARTEX-CIRT", "version": "2.0.0", "informationUri": "https://github.com/skraryan36-web/sec-lab"}},
            "properties": {"bundle": bundle_name},
            "results": results,
        }],
    }

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 artex/cirt_engine.py <bundle_dir> [target_url]")
        sys.exit(1)

    bundle = pathlib.Path(sys.argv[1])
    target_url = sys.argv[2] if len(sys.argv) > 2 else "http://localhost:3000"
    bundle.mkdir(parents=True, exist_ok=True)

    posture = probe_tls_and_headers(target_url, bundle / "headers.txt")
    findings = load_findings(bundle)
    score, rating = compute_risk(findings, posture)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    normalized = {
        "generated_utc": now,
        "bundle": str(bundle),
        "defanged_target": defang_url(target_url),
        "risk_score": score,
        "risk_rating": rating,
        "counts": {
            "total": len(findings),
            "secrets": sum(1 for f in findings if f["category"] == "SECRET"),
            "sca": sum(1 for f in findings if f["category"] == "SCA"),
            "sast": sum(1 for f in findings if f["category"] == "SAST"),
            "missing_headers": len(posture["missing_headers"]),
        },
        "posture": posture,
        "findings": findings,
    }
    (bundle / "findings.json").write_text(json.dumps(normalized, indent=2))
    (bundle / "findings.sarif").write_text(json.dumps(to_sarif(findings, bundle.name), indent=2))

    advisory = f"""# ARTEX BGD e-GOV CIRT Ready Advisory & Triage

- **Generated:** {now}
- **Bundle:** `{bundle}`
- **Defanged Target:** `{defang_url(target_url)}`
- **Composite Risk Score:** **{score}/100 ({rating})**
- **Scope Policy:** Authorized / Defensive Verification Only

## Executive Posture
| Domain | Status / Count | Action SLA |
| :--- | :---: | :--- |
| Secrets Detected | {normalized["counts"]["secrets"]} | P0 (Immediate) |
| SCA Vulnerabilities | {normalized["counts"]["sca"]} | P0/P1 |
| SAST Findings | {normalized["counts"]["sast"]} | P1/P2 |
| Missing Security Headers | {normalized["counts"]["missing_headers"]} | P1 |
| CORS Wildcard (`*`) | {"YES" if posture["cors_wildcard"] else "NO"} | P1 |
| Cookie Flag Issues | {len(posture["cookie_issues"])} | P1 |

## TLS & Transport Snapshot
- **Scheme/Port:** `{posture["tls"]["scheme"]}:{posture["tls"]["port"]}`
- **TLS Version:** `{posture["tls"]["tls_version"] or "N/A (non-HTTPS or local)"}`
- **Certificate Expiry:** `{posture["tls"]["cert_not_after"] or "N/A"}`
- **Notes:** `{posture["tls"]["error"] or "None"}`

## Missing HTTP Security Headers
{", ".join(f"`{h}`" for h in posture["missing_headers"]) if posture["missing_headers"] else "None"}

## Findings (Redacted)
"""
    if findings:
        for f in findings[:50]:
            line_suffix = f":{f['line']}" if f.get("line") else ""
            advisory += f"- **[{f['severity']}/{f['sla']}]** `{f['id']}` ({f['engine']}) on `{f['target']}`{line_suffix}: {f['message']}\n"
    else:
        advisory += "- No static/SCA/secret findings recorded in input JSONs.\n"

    advisory += "\n## Chain-of-Custody Checksums (SHA-256)\n"
    manifest = {}
    for p in sorted(bundle.iterdir()):
        if p.is_file() and p.name != "SHA256SUMS.manifest.json":
            digest = sha256_file(p)
            manifest[p.name] = digest
            advisory += f"- `{p.name}`: `{digest}`\n"

    (bundle / "CIRT_ADVISORY.md").write_text(redact_text(advisory))
    (bundle / "SHA256SUMS.manifest.json").write_text(json.dumps({"generated_utc": now, "files": manifest}, indent=2))
    print(f"[ARTEX-CIRT] Score={score}/100 ({rating}) | Artifacts written to {bundle}")

if __name__ == "__main__":
    main()
