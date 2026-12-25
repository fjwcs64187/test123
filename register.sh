#!/usr/bin/env bash
# CircleCI registration flow runner.
# Usage: ./register.sh [-n COUNT] [--captcha-timeout SECONDS] [--headless]
# Always runs in hybrid mode: browser only fetches the reCAPTCHA ticket,
# HTTP does signup, email verify, login, MFA and the API token request.
# On Linux without a display it wraps the run with xvfb-run automatically.
set -euo pipefail

cd "$(dirname "$0")"

export PYTHONUNBUFFERED=1

# Default config file if missing.
if [ ! -f config.json ]; then
  cp config.example.json config.json
  echo "[*] created config.json from config.example.json"
fi

PYTHON="${PYTHON:-python3}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  PYTHON=python
fi

if ! "$PYTHON" -c "import playwright" >/dev/null 2>&1; then
  echo "[*] installing Python dependencies"
  "$PYTHON" -m pip install -q -r requirements.txt
  "$PYTHON" -m playwright install chromium
fi
if ! "$PYTHON" -c "from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    p.chromium.launch(headless=True).close()" >/dev/null 2>&1; then
  echo "[*] installing Chromium for Playwright"
  "$PYTHON" -m playwright install --with-deps chromium
fi

echo "[*] Cloudflare vision credentials:"
if [ -n "${CF_API_TOKEN:-}" ]; then
  echo "    using env CF_API_TOKEN (custom)"
else
  echo "    using built-in token pool"
fi

# Force hybrid mode in config.json (browser ticket + HTTP flow).
"$PYTHON" - <<'PY'
import json, os
p = "config.json"
with open(p, encoding="utf-8") as f:
    cfg = json.load(f)
cfg["hybrid_first"] = True
if os.environ.get("CIRCLECI_PROTOCOL_FIRST", "1") not in ("1", "true", "yes"):
    cfg["protocol_first"] = False
with open(p, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PY

echo "[*] mode: hybrid (browser fetches captcha ticket, HTTP does the rest)"
ARGS=(--hybrid "$@")
if [ -z "${DISPLAY:-}" ] && command -v xvfb-run >/dev/null 2>&1; then
  echo "[*] no DISPLAY found; running under xvfb-run"
  xvfb-run -a "$PYTHON" -m circleci_register "${ARGS[@]}"
else
  "$PYTHON" -m circleci_register "${ARGS[@]}"
fi

echo "[*] accounts:"
if [ -f accounts/accounts.txt ]; then
  sed 's/----.*/----<redacted>/' accounts/accounts.txt
else
  echo "    (none)"
fi
