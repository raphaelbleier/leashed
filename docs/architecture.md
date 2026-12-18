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
- `enforcer` is a mitmproxy addon (`tools/enforcer/enforcer.py`). Per request it:
  - allows a host only if it is in `in_scope` of an engagement linked under `active/`; `out_of_scope` wins, and path
    entries block only that path
  - applies a per-host token bucket at `rules.rate_limit_rps` (default 1). A request waits up to 15 seconds for a
    token, then gets `429 bb-enforcer: rate limit`
  - forces the headers and User-Agent from `identity.json`
  - answers `403 bb-enforcer: out of scope` otherwise, and writes every decision and response to a JSONL log
  - passes only exact `support_hosts` (hosts the in-scope app loads, never tested) and a short list of platform hosts
    without identity headers
- `tcpgate` (`tools/enforcer/tcpgate.py`) is a SOCKS5 gate for raw TCP. It accepts CONNECT only, by host name, and only
  to the exact `host:port` pairs under `tcp_targets`. IP literals are refused unless listed there.
- `toolbox` is the container where curl and proof-of-concept scripts run.

The enforcer also writes the union of active scopes to `active-scope.yaml`. The hooks read it.

## 2. Hooks in the agent host (heuristic)

Three PreToolUse hooks run before every Bash or WebFetch call. They parse the command text. See `settings.example.json`.

| hook | job | default |
|---|---|---|
| `target-guard.py` | refuse host-side network clients and WebFetch aimed at an in-scope host; only `docker exec ... bb-toolbox` and `playwright-cli` pass | block |
| `scope-guard.py` | extract hosts, URLs, `Host:` headers and ports from the command and compare them with the scope | warn |
| `budget-guard.py` | require a pacing flag on batch tools, refuse destructive patterns (data deletion, brute force, DoS), warn on exploit tools when `allow_exploit` is false | block |

`scope-guard` and `budget-guard` find the scope file through `LEASHED_SCOPE`, then a `.leashed-scope` pin file, then the
newest `engagements/*/scope.yaml`. The first one is the intended route. `tools/claude-shell.sh` sets it. Hook
processes cannot see variables exported inside the agent's shell, which is why a pin file exists.

`--check '<command>'` prints the decision as JSON for other agent hosts. `--selftest` runs the built-in asserts.

## 3. Finding schema and evidence (mechanical)

- `finding.yaml` has 16 flat keys (id, program, platform, title, severity, cvss, status, report_state, report_ref,
  l_level, verification, counterevidence, dupcheck_date, repro_date, blocker, note).
- `tools/finding-lint` checks enums, dates, id against directory name, and status against report state. Status
  `ready` needs proof level L4, a dupcheck date and evidence that passes verification.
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

## Files not in this repository

The private workflow also has a session script that starts the stack, a notification helper, a submission queue,
program discovery and a local dashboard. They are not published. `budget-guard` still recognises the wrapper names
`scripts/traffic exec` and `scripts/leashed` as recorded traffic paths.
