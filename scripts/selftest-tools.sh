#!/usr/bin/env bash
# Checks for the analysis, target-selection and operations tools. Offline: no target traffic, no platform calls.
# Runs on a scratch copy of the tree, so the repository stays clean. Exit 0 = all passed.
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
export PYTHONDONTWRITEBYTECODE=1 LEASHED_DATA="$tmp/data"
unset LEASHED_ROOT
fails=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fails=$((fails+1)); }
check() { local name="$1"; shift; local out; if out="$("$@" 2>&1)"; then ok "$name"; else bad "$name"; echo "$out" | tail -5 | sed 's/^/     /'; fi; }
has() { local name="$1" pat="$2"; shift 2; local out; out="$("$@" 2>&1)"; if grep -qE -- "$pat" <<<"$out"; then ok "$name"; else bad "$name (expected /$pat/)"; echo "$out" | tail -5 | sed 's/^/     /'; fi; }

# scratch tree: tools use <root>/engagements/<slug>, so mirror that layout
mkdir -p "$tmp/root/engagements" "$tmp/root/notes" "$tmp/root/active"
cp -r "$here/tools" "$tmp/root/tools"; cp -r "$here/examples" "$tmp/root/ex"
cp -r "$here/examples/engagement-example" "$tmp/root/engagements/example-co"
ln -s ../engagements/example-co "$tmp/root/active/example-co"
cd "$tmp/root"
T=tools
export LEASHED_PROXYLOG="$tmp/root/ex/proxylog"

PY="gql-recover-run.py authz-diff access-gaps coverage-gaps jswatch gql-recover proxylog2openapi gadget-index legacy-routes apk-endpoints clientside docs-grab advisory-feed gate-score dupcheck radar program-watch lessons bootstrap-engagement make-engagements.py make-identity.py dash saml-idp/idp.py saml-idp/check_response.py dash_lib/data.py dash_lib/render.py"
SH="check-chain.sh radar-run dash-up vpn-watchdog saml-idp/run.sh toolbox-shell/bash"

echo "== syntax"
for f in $PY; do check "python syntax $f" python3 -c "import sys; compile(open(sys.argv[1]).read(), sys.argv[1], 'exec')" "$T/$f"; done
for f in $SH; do check "bash -n $f" bash -n "$T/$f"; done
if command -v node >/dev/null; then for f in clientside-hooks/hooks.js clientside-hooks/init-page.js dash_static/app.js; do check "node --check $f" node --check "$T/$f"; done; else echo "skip node --check (node not installed)"; fi
check "program-filters.example.json parses" python3 -c "import json; json.load(open('$T/program-filters.example.json'))"

echo; echo "== --help"
for f in authz-diff access-gaps coverage-gaps jswatch gql-recover proxylog2openapi gadget-index legacy-routes apk-endpoints clientside docs-grab advisory-feed gate-score dupcheck radar program-watch bootstrap-engagement dash; do
  has "$f --help" '[Uu]sage' python3 -B "$T/$f" --help
done
has "lessons --help" 'lessons' python3 -B "$T/lessons" --help
has "make-engagements.py --help" 'Inputs' python3 -B "$T/make-engagements.py" --help
has "make-identity.py --help" 'Inputs' python3 -B "$T/make-identity.py" --help
has "vpn-watchdog --help" 'usage' bash "$T/vpn-watchdog" --help

echo; echo "== built-in selftests"
has "authz-diff --selftest" 'selftest: PASS' python3 -B "$T/authz-diff" --selftest
has "access-gaps --selftest" 'selftest: PASS' python3 -B "$T/access-gaps" --selftest
has "proxylog2openapi --selftest" 'selftest: PASS' python3 -B "$T/proxylog2openapi" --selftest

echo; echo "== offline runs on the example engagement"
has "coverage-gaps flags the uncovered surface" 'webhook settings' python3 -B "$T/coverage-gaps" example-co
has "gadget-index pairs token-leak" 'gives token-leak' python3 -B "$T/gadget-index" --file ex/primitives-example.md --pairs
has "proxylog2openapi builds a spec" '2 operations' python3 -B "$T/proxylog2openapi" --engagement example-co --engine builtin -o "$tmp/openapi.yaml"
check "openapi has the templated path" grep -q '/api/orders/{id}' "$tmp/openapi.yaml"
has "jswatch ingests a local bundle" 'endpoints \+2' python3 -B "$T/jswatch" example-co --from-dir ex/js --no-jsluice --no-sourcemaps
check "jswatch report written" test -n "$(ls engagements/example-co/work/jswatch-*.md 2>/dev/null)"
has "lessons build" 'lessons:.*closed report' python3 -B "$T/lessons" build
has "dash build" 'built [0-9]+ pages' python3 -B "$T/dash" build --out "$tmp/dash-out"
check "dash index.html exists" test -s "$tmp/dash-out/index.html"
mkdir -p "$tmp/data/docs/example-co"; printf 'A removed member loses access immediately.\nService accounts are not affected.\n' > "$tmp/data/docs/example-co/a.md"
has "docs-grab search" 'removed member' python3 -B "$T/docs-grab" search example-co 'removed member'
if [ "${LEASHED_ONLINE:-0}" = 1 ]; then has "gate-score --engagement" 'candidates' python3 -B "$T/gate-score" --engagement example-co --out -; fi
has "program-watch loads the example filters" 'example-program-a' python3 -c "
import json; print(json.load(open('$T/program-filters.example.json'))['alias_rejected'])"
has "program-watch filter regex builds" 'ok' python3 -B -c "
import importlib.machinery as m, importlib.util as u
l = m.SourceFileLoader('pw', '$T/program-watch'); s = u.spec_from_loader('pw', l); mod = u.module_from_spec(s); l.exec_module(mod)
assert mod.BIGTECH.match('google') and not mod.BIGTECH.match('someone-else'); print('ok')"
has "make-identity fill()" 'octo' python3 -B -c "
import importlib.machinery as m, importlib.util as u
l = m.SourceFileLoader('mi', '$T/make-identity.py'); s = u.spec_from_loader('mi', l); mod = u.module_from_spec(s); l.exec_module(mod)
print(mod.fill('User-Agent: tool-<username>', 'octo'))"
has "make-engagements host_of()" 'api.example.com' python3 -B -c "
import importlib.machinery as m, importlib.util as u
l = m.SourceFileLoader('me', '$T/make-engagements.py'); s = u.spec_from_loader('me', l); mod = u.module_from_spec(s); l.exec_module(mod)
print(mod.host_of('https://api.example.com/v1'))"

echo; echo "== no personal data in the tool tree"
if grep -rnIE 'bleier|raphael|/home/[a-z]|@gmail|wearehackerone|intigriti\.me|bugcrowdninja|ntfy|privado|eyJ[A-Za-z0-9_-]{10,}|MYTHOS_|/mnt/linux-data' "$here/tools" "$here/examples/proxylog" "$here/examples/js" "$here/examples/primitives-example.md" --exclude-dir=__pycache__ | grep -v '/home/pentester'; then bad "personal-data pattern found"; else ok "no personal-data pattern"; fi

echo
if [ "$fails" -eq 0 ]; then echo "TOOLS CHECKS PASSED"; else echo "$fails TOOLS CHECK(S) FAILED"; exit 1; fi
