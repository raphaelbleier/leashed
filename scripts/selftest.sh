#!/usr/bin/env bash
# Runs every check in the repository. Exits non-zero on the first failure.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
EX=examples/engagement-example
step() { printf '\n== %s\n' "$*"; }

step "py_compile"
pyc="$(mktemp -d)"
for f in $(find . -path ./.git -prune -o -type f \( -name '*.py' -o -name finding-lint -o -name evidence-pin -o -name evidence-verify \) -print); do
  "$PY" - "$f" "$pyc/out.pyc" <<'EOF'
import sys, py_compile
py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)
EOF
  echo "compiled $f"
done

step "hook and enforcer self-tests"
"$PY" tools/enforcer/enforcer.py
"$PY" tools/hooks/scope-guard.py --selftest
"$PY" tools/hooks/budget-guard.py --selftest
"$PY" tools/hooks/target-guard.py --selftest

step "hooks, gate, intel tools, skills"
for t in hooks_test gates_test intel_test root_test skills_check; do "$PY" -B "scripts/tests/$t.py"; done

step "enforcer through real mitmproxy flows"
if docker info >/dev/null 2>&1; then "$PY" -B scripts/tests/enforcer_test.py; else echo "SKIPPED: needs Docker"; fi

step "oob receiver"
if [ -d oob-worker/node_modules ]; then "$PY" -B scripts/tests/oob_test.py; else echo "SKIPPED: run npm ci in oob-worker/ first"; fi

step "example engagement: lint, verify"
"$PY" tools/finding-lint $EX/findings/ex-001
"$PY" tools/evidence-verify $EX/findings/ex-001

step "evidence-pin on a copy, then tamper check"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp" "$pyc"' EXIT
mkdir -p "$tmp/f"
cp $EX/findings/ex-001/finding.yaml "$tmp/f/"
for r in baseline proof control; do
  "$PY" tools/evidence-pin "$tmp/f" --role $r --request $EX/samples/$r-request.txt --response $EX/samples/$r-response.txt >/dev/null
done
"$PY" tools/evidence-verify "$tmp/f"
if grep -rq 'demo-secret-value\|demo-low-role-token' "$tmp/f/evidence"; then echo "FAIL: pinned copy still holds a credential"; exit 1; fi
echo tampered >> "$tmp/f/evidence/raw/02-proof-response.txt"
if "$PY" tools/evidence-verify "$tmp/f" >/dev/null 2>&1; then echo "FAIL: tampered evidence passed verify"; exit 1; fi
echo "ok: tampered evidence rejected"

step "negative lint case"
mkdir -p "$tmp/wrong-name"
cp $EX/findings/ex-001/finding.yaml "$tmp/wrong-name/"
if "$PY" tools/finding-lint "$tmp/wrong-name" >/dev/null 2>&1; then echo "FAIL: lint accepted id != directory name"; exit 1; fi
echo "ok: lint rejected a finding whose id does not match its directory"

step "example vs enforcer scope logic and hooks"
"$PY" scripts/example_check.py

step "eval harness"
"$PY" eval/run.py --help >/dev/null
"$PY" -c "import json; d=json.load(open('eval/prompts.json')); assert len(d)>=10; print('prompts ok:', len(d))"

step "SVG well-formed"
for s in assets/*.svg; do "$PY" -c "import sys,xml.dom.minidom as m; m.parse(sys.argv[1])" "$s"; echo "ok $s"; done

bash "$(dirname "$0")/selftest-tools.sh" || exit 1

printf '\nALL CHECKS PASSED\n'
