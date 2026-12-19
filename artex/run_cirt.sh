#!/usr/bin/env bash
set -euo pipefail
TARGET_URL="${1:-http://localhost:3000}"
LATEST_BUNDLE="${2:-$(ls -td reports/artex/* 2>/dev/null | head -n 1 || true)}"

if [[ -z "${LATEST_BUNDLE}" ]]; then
  ./artex/artex.sh
  LATEST_BUNDLE="$(ls -td reports/artex/* | head -n 1)"
fi

python3 artex/cirt_engine.py "${LATEST_BUNDLE}" "${TARGET_URL}"
