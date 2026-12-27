#!/usr/bin/env bash
# Prove the proxy chain against the harmless selftest-echo engagement only
# (postman-echo.com, api.ipify.org). Never point this at a program target.
set -uo pipefail
ROOT="${LEASHED_ROOT:-$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)}"
fail=0
ok()  { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }
[[ -e "$ROOT/active/selftest-echo" ]] || { echo "activate first: ln -s ../engagements/selftest-echo $ROOT/active/"; exit 2; }

ENF=(docker exec bb-toolbox curl -s -m 20 -x http://127.0.0.1:8081 --cacert /ca/enforcer-ca.pem)   # enforcer leg
CAIDO=(docker exec bb-toolbox curl -s -m 30)                                                       # toolbox env: via Caido
AS_CAIDO=(docker exec -u 996 bb-toolbox curl -s -m 20 -4 --noproxy '*' --cacert /ca/enforcer-ca.pem) # Caido's uid, no proxy set

# 1. egress is the VPN, not home
home="$(curl -s -m 10 https://api.ipify.org)"
exit_ip="$("${ENF[@]}" https://api.ipify.org)"
[[ "$exit_ip" =~ ^[0-9.]+$ && "$exit_ip" != "$home" ]] && ok "egress via VPN ($exit_ip, home $home)" || bad "egress ip '$exit_ip' (home $home)"

# 2. in scope passes, identity forced
body="$("${ENF[@]}" https://postman-echo.com/headers)"
[[ "$body" == *'"x-bb-selftest":"injected"'* && "$body" == *'-BugBounty-selftest-31337'* ]] \
  && ok "in-scope request passes with header + UA injected" || bad "injection: $body"

# 3. out of scope is blocked with a clear 403
hdr="$("${ENF[@]}" -o /dev/null -w '%{http_connect}' https://example.com/)"   # refused at CONNECT
[[ "$hdr" == 403 ]] && ok "out-of-scope example.com -> 403" || bad "out-of-scope got $hdr"

# 4. rate limit (1 rps): 4 back-to-back requests need >= ~3 s
sleep 2; t0=$(date +%s.%N)
for _ in 1 2 3 4; do "${ENF[@]}" -o /dev/null https://postman-echo.com/get; done
dt=$(echo "$(date +%s.%N) - $t0" | bc)
(( $(echo "$dt >= 2.5" | bc) )) && ok "rate limit paced 4 requests over ${dt%.*}s" || bad "rate limit: 4 requests in ${dt}s"

# 5. no way around the enforcer
docker exec bb-toolbox curl -s -m 8 --noproxy '*' https://api.ipify.org >/dev/null && bad "toolbox reached the net directly" || ok "direct egress from toolbox blocked"
body="$("${AS_CAIDO[@]}" https://postman-echo.com/headers)"
[[ "$body" == *'"x-bb-selftest":"injected"'* ]] && ok "Caido's own connections are forced through the enforcer" || bad "caido-uid path: $body"
code="$("${AS_CAIDO[@]}" -o /dev/null -w '%{http_code}' https://example.com/)"
[[ "$code" == 403 ]] && ok "Caido's own connections out of scope -> 403" || bad "caido-uid out of scope got $code"

# 6. the full chain through Caido (needs Caido's one-time login + a project)
body="$("${CAIDO[@]}" https://postman-echo.com/headers)"
if [[ "$body" == *'"x-bb-selftest":"injected"'* ]]; then ok "curl -> Caido -> enforcer -> VPN"
elif [[ "$body" == *Caido* ]]; then echo "SKIP  Caido not set up yet (login + project at http://127.0.0.1:8080)"
else bad "via Caido: ${body:0:200}"; fi

exit $fail
