#!/usr/bin/env bash
# Comprehensive Security & MKP Audit Suite for hitachi_vsp_rest
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PLUGIN_DIR="${PLUGIN_DIR:-$REPO_ROOT/plugin/hitachi_vsp_rest}"
MKP_FILE="${MKP_FILE:-$REPO_ROOT/dist/hitachi_vsp_rest-1.0.0.mkp}"
PYTHON_BIN="${PYTHON_BIN:-$REPO_ROOT/.venv/bin/python}"
PYTEST_BIN="${PYTEST_BIN:-$REPO_ROOT/.venv/bin/pytest}"
RUFF_BIN="${RUFF_BIN:-$REPO_ROOT/.venv/bin/ruff}"

if [ ! -x "$PYTHON_BIN" ]; then PYTHON_BIN="python3"; fi
if [ ! -x "$PYTEST_BIN" ]; then PYTEST_BIN="pytest"; fi
if [ ! -x "$RUFF_BIN" ]; then RUFF_BIN="ruff"; fi

PASS_COUNT=0
FAIL_COUNT=0

pass() {
  echo "  [PASS] $1"
  PASS_COUNT=$((PASS_COUNT + 1))
}

fail() {
  echo "  [FAIL] $1"
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

echo "================================================================="
echo " HITACHI VSP REST — SECURITY & RELEASE AUDIT SUITE"
echo "================================================================="

echo ""
echo "[1/6] Static code security scan (no eval/exec/subprocess/os.system/pickle/.unsafe)"
if grep -rnE "(eval\(|exec\(|subprocess|os\.system|pickle|\.unsafe\()" "$PLUGIN_DIR" >/dev/null 2>&1; then
  fail "Dangerous call found in plugin code!"
else
  pass "Static security scan clean (0 dangerous calls)"
fi

echo "[2/6] Ruff lint check (plugin, simulator, tests)"
if "$RUFF_BIN" check "$REPO_ROOT/plugin" "$REPO_ROOT/simulator" "$REPO_ROOT/tests" >/dev/null 2>&1; then
  pass "Ruff lint passed with zero warnings/errors"
else
  fail "Ruff lint reported issues!"
fi

echo "[3/6] Unit, security & live HTTPS simulator tests (pytest)"
if "$PYTEST_BIN" -v "$REPO_ROOT/tests" >/dev/null 2>&1; then
  pass "All pytest unit, security, and simulator tests passed"
else
  fail "One or more pytest tests failed!"
fi

echo "[4/6] Exchange Markdown angle-bracket validation (docs/CHECKMK_EXCHANGE.md)"
if "$PYTHON_BIN" - "$REPO_ROOT/docs/CHECKMK_EXCHANGE.md" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"## Exchange Description \(Copy & Paste Markdown\)\s*```markdown\n(.*?)\n```", text, re.S)
if not m:
    sys.exit(1)
body = m.group(1)
if "<" in body or ">" in body:
    sys.exit(2)
PY
then
  pass "Exchange description Markdown contains zero forbidden angle brackets"
else
  fail "Exchange description Markdown missing or contains forbidden '<' / '>' characters!"
fi

echo "[5/6] MKP outer archive audit (modern cmk_addons_plugins only)"
if [ ! -f "$MKP_FILE" ]; then
  fail "MKP file not found at $MKP_FILE (build it first)"
else
  OUTER_LIST=$(tar -tzf "$MKP_FILE" 2>/dev/null | sort)
  EXPECTED_OUTER=$(printf "cmk_addons_plugins.tar\ninfo\ninfo.json")
  if [ "$OUTER_LIST" = "$EXPECTED_OUTER" ]; then
    pass "MKP outer archive contains only info, info.json, cmk_addons_plugins.tar"
  else
    fail "Unexpected outer MKP contents: $OUTER_LIST"
  fi
fi

echo "[6/6] MKP inner archive audit (executable bit, no .pyc, no world-writable, no test secrets)"
if [ ! -f "$MKP_FILE" ]; then
  fail "MKP file not found at $MKP_FILE"
elif ! INNER_LIST=$(tar -xzOf "$MKP_FILE" cmk_addons_plugins.tar 2>/dev/null | tar -tvf - 2>/dev/null) || [ -z "$INNER_LIST" ]; then
  fail "Unable to read inner MKP archive ($MKP_FILE)!"
elif echo "$INNER_LIST" | grep -qE "(\.pyc|__pycache__|^.{8}w)"; then
  fail "Found .pyc, __pycache__, or world-writable file in MKP archive!"
elif ! echo "$INNER_LIST" | grep -qE "^-.{2}x.*hitachi_vsp_rest/libexec/agent_hitachi_vsp_rest$"; then
  fail "Special agent entrypoint in MKP archive is missing executable permission!"
elif tar -xzOf "$MKP_FILE" cmk_addons_plugins.tar | grep -qa "hitachi123"; then
  fail "Found test password inside MKP archive!"
else
  pass "MKP inner archive clean (+x entrypoint, zero .pyc/world-writable/test credentials)"
fi

echo ""
echo "================================================================="
echo " SUMMARY: PASS=$PASS_COUNT  FAIL=$FAIL_COUNT"
echo "================================================================="
[ "$FAIL_COUNT" -eq 0 ]
