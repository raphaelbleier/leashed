# Architecture

Leashed has four layers. The first two act on what the agent sends. The last two act on what the agent claims.

![Architecture](../assets/architecture.svg)

## 1. Network layer (hard)

`docker-compose.yml` starts five containers that share one network namespace (the `egress` container).

- `egress` runs tun2socks against a SOCKS5 account of your VPN. Its firewall lets only the enforcer user (uid 1500)
  leave through the tunnel. Caido (uid 996) is redirected into the enforcer by iptables whatever its own upstream setting
  says. Everything else, including the toolbox (uid 1000), can reach loopback only. If the tunnel is down, nothing
  leaves.
- `caido` is the interception proxy on 127.0.0.1:8080. It keeps the history that serves as evidence.
- `enforcer` is a mitmproxy addon (`tools/enforcer/enforcer.py`, parsing in `scope.py`, gates in `gates.py`). It is
  started by `start.sh`, which copies the addon and refuses to start if it does not load. Per request it:
  - takes only a plain request target: a path that starts with `/` (`*` for OPTIONS), never an absolute-form URL
  - checks the name it will connect to: Host header or `:authority`, SNI and destination must agree (a mismatch with
    SNI gets `421`). A name that resolves to a private
    or loopback address is refused unless the scope lists that address
  - allows a host only if it is in `in_scope` of an engagement linked under `active/`, on port 80, 443 or a named port;
    `out_of_scope` wins, and path entries limit or block only that path
  - takes a token from the engagement's bucket and the host's bucket at `rules.rate_limit_rps` (default 1). A request
    waits up to 60 seconds, then gets `429 bb-enforcer: rate limit`; the scope is checked again after the wait
  - applies the capability gates (next section)
  - forces the headers and User-Agent from `identity.json` and drops any `X-BB-*` control header
  - answers `403` otherwise, and writes every decision and response to a JSONL log with secrets in URLs redacted. A
    `request` line is written before anything is forwarded; if it cannot be written, the request is refused

  Every error in a hook refuses the request, and raw TCP is not relayed. A scope entry that cannot be parsed disables its
  engagement; `tools/scope-lint` lists such entries beforehand. So does a top-level key that looks like a misspelt
  one (`out-of-scope`); other unknown keys and a missing `identity.json` are warnings. An engagement with errors or an
  empty or missing `scope.yaml` keeps the `out_of_scope` entries last read from it, stored in
  `${LEASHED_DATA}/enforcer/exclusions.json`. `support_hosts` of an engagement (hosts the in-scope
  app loads, never tested) and the platform and infrastructure hosts in `operator.yaml` pass on port 443 without identity
  headers.
- `tcpgate` (`tools/enforcer/tcpgate.py`) is a SOCKS5 gate for raw TCP. It accepts CONNECT only, by host name, and only
  to the exact `host:port` pairs under `tcp_targets`. IP literals are refused unless listed there, and a name that
  resolves to a private address is refused unless the scope lists it.
- `toolbox` is the container where curl and proof-of-concept scripts run. It sees `engagements/` read-only and writes
  to `/bb/out` (`${LEASHED_DATA}/toolbox-out`).

The enforcer also writes the union of active scopes and their valid capabilities to
`${LEASHED_DATA}/enforcer/active-scope.yaml`, at startup and every 5 seconds. The hooks read it.

### Capabilities and operator config

`race_burst`, `scanner` and `oob` are off unless an engagement's `scope.yaml` proves each with a policy quote, its URL
and exact in-scope hosts ([operating-rules.md](operating-rules.md#capabilities-off-by-default)).

- **race_burst:** members of a burst send `X-BB-Race: <id>;n=<N>`, N from 2 to at most 20. The enforcer holds them for
  up to 2 seconds and releases them together, then the engagement cools down for at least 60 seconds. An incomplete
  burst is refused. This is near-simultaneous release, not a single-packet attack.
- **scanner:** off, a host that sees more than 300 distinct paths in 10 minutes gets 429. On, the engagement has a
  budget of 5000 requests a day to its scanner hosts. Both numbers are operator settings.
- **oob:** a payload that names a public callback service is refused. A payload that names your receiver passes only
  with a live token of that engagement, sent to one of the capability's hosts. The receiver itself is reachable
  (GET only) while some engagement has `oob` on.

`operator.yaml` (example: `tools/enforcer/operator.example.yaml`) is the researcher's own configuration: platform and
infrastructure hosts, the receiver's host name, further callback domains and the scanner numbers. A missing or broken
file allows none of those hosts. Without `oob.receiver_host` the payload filter does not know your receiver.

## 2. Hooks in the agent host (heuristic)

Three PreToolUse hooks run before every Bash or WebFetch call. They parse the command text. See `settings.example.json`.

| hook | job | default |
|---|---|---|
| `target-guard.py` | refuse host-side network clients and WebFetch aimed at an in-scope host, `docker exec -u` or `--privileged`, `docker run` with network access, and clients run in any container but `bb-toolbox` | block |
| `scope-guard.py` | extract hosts, URLs, `Host:` headers and ports from the command and compare them with the scope | warn |
| `budget-guard.py` | allow a batch scanner only with the `scanner` capability and a pacing flag, refuse destructive patterns (data deletion, brute force, DoS), warn on exploit tools when `allow_exploit` is false | block |

All three read commands through `cmdparse.py`, which unwraps wrappers, subshells, `sh -c` and `docker exec`. A
`LEASHED_SCOPE` that names a missing file blocks commands that would send traffic.

`scope-guard` and `budget-guard` find the scope file through `LEASHED_SCOPE`, then a `.leashed-scope` pin file, then the
newest `engagements/*/scope.yaml`. The first one is the intended route. `tools/claude-shell.sh` sets it. Hook
processes cannot see variables exported inside the agent's shell, which is why a pin file exists.

`--check '<command>'` prints the decision as JSON for other agent hosts. `--selftest` runs the built-in asserts.

## 3. Finding schema and evidence (mechanical)

- `finding.yaml` has 16 flat keys (id, program, platform, title, severity, cvss, status, report_state, report_ref,
  l_level, verification, counterevidence, dupcheck_date, repro_date, blocker, note).
- `tools/finding-lint` checks enums, dates, id against directory name, and status against report state. Status
  `ready` runs the submit gate
  (next point).
- `tools/dash_lib/gate.py` is the submit gate, also run by `finding-lint --gate <dir>` on any status. It wants proof
  level L4, a `dupcheck.txt` at most 3 days old, a fresh run of the validator (`poc-run-fresh.txt`), differing
  baseline, proof and control evidence, a `gate.yaml` with impact, victim, by-design check and predicted objection, and
  a severity that matches the CVSS 3.1 vector. It checks that these exist and do not contradict each other, not that
  they are true.
- `tools/coverage-gaps --check` fails while a declared surface x class cell has no ledger row or waiver.
- `tools/evidence-pin` copies a request and response pair into `evidence/raw/`, redacts credentials, and records the
  sha256 of the redacted copies in `evidence/manifest.json`. Roles are baseline, proof, control and verification.
- `tools/evidence-verify` fails on a hash mismatch, a missing file, or a manifest without a `control` row. It prints
  `REPORT STALE` when evidence is newer than the report text.

## 4. Human gate (policy)

![Pipeline](../assets/pipeline.svg)

Proof levels: L0 idea, L1 surface confirmed, L2 guard located, L3 bypass confirmed with own accounts and a negative
control, L4 validator plus independent reproduction. A fresh agent that sees only `findings/<id>/` reproduces the
finding. Then the researcher is asked once, with title, severity, program and payout range. Only a clear yes leads to
submission. Nothing in this repository files a report.

## Environment variables

| variable | used by | meaning |
|---|---|---|
| `LEASHED_SCOPE` | hooks | path to the engagement `scope.yaml` |
| `LEASHED_SCOPE_ENFORCE` | scope-guard | `warn` (default), `ask`, `block` |
| `LEASHED_BUDGET_ENFORCE` | budget-guard | `block` (default), `warn`, `off` for the pacing check |
| `LEASHED_DESTRUCTIVE` | budget-guard | `block` (default), `warn` for lab runs |
| `LEASHED_HOME`, `LEASHED_DATA` | claude-shell.sh, compose | checkout and data directory |
| `BB_ROOT`, `BB_LOG`, `BB_DATA` | enforcer | roots inside the container (`/bb`, `/log`, `/data`) |
| `BB_OPERATOR` | enforcer | path of `operator.yaml`, default `$BB_DATA/operator.yaml` |
| `OOB_URL`, `OOB_SECRET` | tools/oob | your receiver and its secret |

## Files not in this repository

The private workflow also has a session script that starts the stack, a notification helper, mail and SMS readers and a
queue of the researcher's own submissions. They are not published. `budget-guard` still recognises the wrapper names
`scripts/traffic exec` and `scripts/leashed` as recorded traffic paths.
