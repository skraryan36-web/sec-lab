import hashlib, json, pathlib, re, sys

bundle = pathlib.Path(sys.argv[1])
out_md = bundle / "CIRT_TRIAGE.md"

def mask_secrets(text: str) -> str:
    patterns = [
        r"github_pat_[A-Za-z0-9_]+",
        r"ghp_[A-Za-z0-9]+",
        r"AIza[0-9A-Za-z\-_]+",
        r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[^'\"\s,;]+",
    ]
    for p in patterns:
        text = re.sub(p, "[REDACTED]", text)
    return text

lines = [
    "# ARTEX CIRT Triage & Evidence Summary",
    f"- **Bundle:** `{bundle}`",
    "",
    "## Secret & IOC Highlights (Redacted)",
]

trivy_path = bundle / "trivy.json"
secret_hits = []
if trivy_path.exists():
    try:
        data = json.loads(trivy_path.read_text(errors="ignore"))
        for r in data.get("Results", []):
            target = r.get("Target", "unknown")
            for s in r.get("Secrets", []) or []:
                secret_hits.append(f"- `{target}` | `{s.get('RuleID','secret')}` | Severity: `{s.get('Severity','HIGH')}`")
    except Exception as e:
        secret_hits.append(f"- Parse note: {e}")

lines.extend(secret_hits if secret_hits else ["- No Trivy secret entries in bundle."])

hdr_path = bundle / "headers.txt"
lines += ["", "## HTTP Header Posture"]
if hdr_path.exists():
    raw_hdr = mask_secrets(hdr_path.read_text(errors="ignore")).strip()
    lines.append("```text\n" + raw_hdr[:1200] + "\n```")

sums_path = bundle / "SHA256SUMS.txt"
lines += ["", "## Integrity Checksums"]
if sums_path.exists():
    lines.append("```text\n" + sums_path.read_text(errors="ignore").strip() + "\n```")

out_md.write_text(mask_secrets("\n".join(lines) + "\n"))
digest = hashlib.sha256(out_md.read_bytes()).hexdigest()
print(f"[ARTEX] Wrote {out_md} (sha256={digest[:16]}...)")
