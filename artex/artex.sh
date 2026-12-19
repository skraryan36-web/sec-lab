#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="${1:-.}"
TARGET_URL="${2:-http://localhost:3000}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="reports/artex/${STAMP}"
mkdir -p "$OUT_DIR"

echo "[ARTEX] Starting defensive audit at ${STAMP}"
echo "[ARTEX] Workspace target: ${TARGET_DIR}"
echo "[ARTEX] Authorized lab URL: ${TARGET_URL}"

{
  echo "# ARTEX Defensive Audit Bundle"
  echo "- Timestamp (UTC): ${STAMP}"
  echo "- Target Path: ${TARGET_DIR}"
  echo "- Target URL: ${TARGET_URL}"
  echo "- Policy: Authorized/local defensive verification only"
} > "${OUT_DIR}/manifest.md"

if command -v semgrep >/dev/null 2>&1; then
  semgrep scan --config auto --json "$TARGET_DIR" > "${OUT_DIR}/semgrep.json" 2>/dev/null || true
  echo "[ARTEX] Semgrep scan completed."
else
  echo "[ARTEX] Semgrep not found; skipped."
fi

if command -v trivy >/dev/null 2>&1; then
  trivy fs --scanners vuln,secret,misconfig --format json -o "${OUT_DIR}/trivy.json" "$TARGET_DIR" 2>/dev/null || true
  echo "[ARTEX] Trivy FS (vuln/secret/misconfig) completed."
else
  echo "[ARTEX] Trivy not found; skipped."
fi

if command -v curl >/dev/null 2>&1; then
  curl -sS -I --max-time 10 "$TARGET_URL" > "${OUT_DIR}/headers.txt" 2>/dev/null || echo "unreachable" > "${OUT_DIR}/headers.txt"
  echo "[ARTEX] HTTP header snapshot saved."
fi

sha256sum "${OUT_DIR}"/* > "${OUT_DIR}/SHA256SUMS.txt"
echo "[ARTEX] Integrity checksums generated at ${OUT_DIR}/SHA256SUMS.txt"
