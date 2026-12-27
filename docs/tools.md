# Tools

Everything under `tools/` that is not an enforcer or a hook. The enforcer, hooks, `finding-lint`, `evidence-pin` and `evidence-verify` are described in `architecture.md` and `operating-rules.md`.

## Layout and conventions

- The tools assume this tree: `<root>/tools`, `<root>/engagements/<slug>/{scope.yaml,identity.json,findings,work}`, `<root>/active/<slug>` (symlinks to the engagements you may currently touch), `<root>/notes` (generated digests), `<root>/secrets` (git-ignored). `examples/engagement-example` has the same shape; copy it to `engagements/example-co` to try the offline tools.
- Large or generated data goes to `${LEASHED_DATA:-./data}` (caches, snapshots, proxylog, downloaded binaries).
- Network column: **none** = reads local files only; **platform API** = talks to a bug bounty platform, public registry, archive or DNS-over-HTTPS service, never to a target; **target** = sends requests to in-scope hosts, only through the proxy chain (toolbox container -> Caido -> enforcer -> VPN), so scope, identity header and rate limit apply.
- Tools that write reports put them in `engagements/<slug>/work/` or `notes/`. None of them submits anything or activates an engagement.

## Using one checkout for another tree

`LEASHED_ROOT` names the directory with `engagements/`, `active/`, `notes/`, `findings/` and `secrets/`. When it is set, every tool reads and writes there; when it is unset, the root is the checkout the tool lies in. Sibling tools, the enforcer, `dash_static`, `clientside-hooks` and `saml-idp` always come from the tool's own directory. `tools/dash` takes the submit-queue and `tools/submit-watch` from the root as well, and `LEASHED_DASH_ROOT` still wins for it. `tools/oob` also accepts `BB_ROOT`. A private repository can therefore keep its data and link `tools/<name>` to a small launcher that sets the variables and runs the tool from a public checkout. The hooks take their project directory from the host as before. `scripts/tests/root_test.py` covers this.

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `LEASHED_ROOT` | most tools | root of the engagement tree, default the checkout |
| `LEASHED_DATA` | most tools | data directory, default `./data` |
| `LEASHED_PROXYLOG` | authz-diff, proxylog2openapi, jswatch (via `LEASHED_DATA/proxylog`) | directory with `proxy-*.jsonl` written by the enforcer/Caido logger |
| `H1_API_USER`, `H1_API_TOKEN` | dupcheck, bootstrap-engagement, program-watch | HackerOne API credentials, read from `secrets/platform-tokens.env` (KEY=VALUE lines) |
| `INTIGRITI_TOKEN` | same, plus radar | Intigriti researcher API token, same file |
| `LEASHED_HANDLE_H1`, `_IT`, `_YWH`, `_BC` | bootstrap-engagement, make-identity.py | your researcher handle per platform; goes into the User-Agent / identity header the program asks for |
| `LEASHED_PROGRAM_FILTERS` | program-watch | JSON file with your drop lists (copy `tools/program-filters.example.json`) |
| `LEASHED_CAIDO_MCP` | authz-diff, access-gaps | path of the `caido-mcp-server` binary (`--source caido`) |
| `LEASHED_YWH_CREDITS`, `LEASHED_H1_TRIALS` | gate-score | your YesWeHack credits / HackerOne trial reports |
| `LEASHED_GATESCORE_CACHE`, `LEASHED_DUPCHECK_CACHE`, `LEASHED_LEGACY_CACHE` | gate-score, dupcheck, legacy-routes | cache directories |
| `LEASHED_ADVISORY_DIR`, `LEASHED_ADVISORY_STATE` | advisory-feed | advisory-database clone and state file |
| `LEASHED_RADAR_DIR`, `LEASHED_RADAR_OUT`, `LEASHED_RADAR_STATE` | radar | radar data, digest and state locations |
| `LEASHED_DASH_PIDFILE`, `LEASHED_DASH_ROOT` | dash, dash-up | dashboard pidfile and repo root |
| `JSLUICE`, `SOURCEMAPPER`, `MITM2OPENAPI`, `OASDIFF`, `GQLINSPECTOR`, `APKEEP` | jswatch, proxylog2openapi, radar, apk-endpoints | paths of optional helper binaries, default under `${LEASHED_DATA}` |


## Analysis tools

| Tool | What it does | Inputs | Network | Env |
|---|---|---|---|---|
| authz-diff | Replays one request per identity (A, B, low role, anon) and classifies the answers (BOLA, missing auth, enforced). `--selftest`, `--dry-run`, `--recheck <finding-dir>` (resends a pinned GET or HEAD proof before submitting) | proxylog or Caido history, `work/authz-profiles.json`, optional OpenAPI spec | target (through the chain; writes need `--allow-writes`) | `LEASHED_PROXYLOG`, `LEASHED_CAIDO_MCP` |
| access-gaps | Access matrix (route x identity) and producer-to-consumer object flow from Caido history; lists leads. `--selftest` | Caido history via `caido-mcp-server`, `scope.yaml`, `authz-profiles.json` | none (reads the local Caido) | `LEASHED_CAIDO_MCP` |
| coverage-gaps | Lists untested surfaces of the coverage ledger. `--check` fails on an open `[cj:classes]` cell, `--siblings <class> <route>` lists routes not yet tested for a class, `--all` | `work/coverage.tsv`, `work/surface.md`, proxylog; `work/access-gaps.json` for `--siblings` | none | `LEASHED_PROXYLOG` |
| jswatch | Tracks JS bundles of an engagement, extracts endpoints, secrets, GraphQL operations, source maps; diffs against the last run; writes `work/stack.tsv` (detected packages and versions) | proxylog, `--from-dir` for local files; `--refetch` fetches bundles; `--retire-repo` for version patterns | none with `--from-dir`; target with `--refetch` | `JSLUICE`, `SOURCEMAPPER`, `JSWATCH_RETIRE_REPO` |
| gql-recover | Blind GraphQL schema recovery (clairvoyance) with a hard throttle | URL, your own wordlist | target | `LEASHED_DATA` |
| gql-recover-run.py | Container-side helper of gql-recover | - | target | - |
| proxylog2openapi | Builds an OpenAPI spec of observed endpoints from the proxylog. `--selftest` | proxylog | none | `LEASHED_PROXYLOG`, `MITM2OPENAPI` |
| gadget-index | Indexes a primitives file as chain gadgets (gives/needs tags) and pairs them per program | a primitives markdown file (`notes/primitives.md`, example: `examples/primitives-example.md`) | none | - |
| legacy-routes | Historical routes of in-scope hosts that today's client no longer calls | `scope.yaml`, work files | platform API (Wayback CDX only) | `LEASHED_LEGACY_CACHE` |
| apk-endpoints | Extracts endpoints, hosts and key-like strings from local APK/XAPK files | APK path, jadx/Java/apktool under `${LEASHED_DATA}/bin/apk-tools` | none | `JSLUICE` |
| clientside, clientside-hooks/ | Passive client-side hooks (postMessage, storage, URL-to-DOM sinks) for `playwright-cli`; dump and summary | a Playwright session | target (the browser you drive) | - |
| docs-grab | Builds and searches an offline corpus of a vendor's public docs for "is this by design?" | vendor repos / `llms.txt` / Wayback pages | platform API (github.com, archive.org) for `fetch`; none for `search` | `LEASHED_DATA` |
| advisory-feed | n-day feed from github/advisory-database filtered by CWE, package, repo. `--stack work/stack.tsv` ranks known advisories for the detected versions by KEV, EPSS and severity into `work/cve-triage.md`; every row is a lead, not a finding | local clone, updated with `git fetch`; with `--stack` OSV, KEV, EPSS, NVD | platform API; `--no-update` uses only local data and cache. `--stack` sends package names and versions | `LEASHED_ADVISORY_DIR`, `LEASHED_ADVISORY_STATE`, `LEASHED_ADVISORY_CACHE`, `NVD_API_KEY` |
| depconf-check | Which dependency names are unclaimed on npm or PyPI; `--dry-run` lists the names. Never publishes | manifests, lockfiles, source maps, `stack.tsv` | platform API (public registries, names only) | - |
| takeover-check | Subdomain-takeover triage from CT names and DNS answers you already have | `--ct`, `--dns`, `--scope` | none | - |
| scope-lint | Lists every scope entry the enforcer cannot use; exit 1 when a file would disable its engagement | `scope.yaml`, `identity.json` | none | - |
| oob | Client for your own callback receiver: `new`, `poll`, `list`, `revoke` ([oob.md](oob.md)) | an active engagement with the `oob` capability | your receiver only | `OOB_URL`, `OOB_SECRET` |
| check-chain.sh | Proves the proxy chain against the harmless echo engagement | `active/selftest-echo` | target (echo hosts only) | - |

## Target selection and operations

| Tool | What it does | Inputs | Network | Env |
|---|---|---|---|---|
| gate-score | Scores a program on paper before you spend time on it (signup path, pricing, edge, platform limits) | engagement slugs or `--program PLAT:HANDLE` | platform API (Wayback, DoH, platform APIs) | `LEASHED_YWH_CREDITS`, `LEASHED_H1_TRIALS`, `LEASHED_GATESCORE_CACHE` |
| dupcheck | Duplicate lookup and dup-pressure metric before a write-up; `--out <finding-dir>` writes the `dupcheck.txt` the submit gate reads and keeps your `## notes` | program slug or `PLAT:HANDLE`, keywords | platform API | `H1_API_USER`, `H1_API_TOKEN`, `LEASHED_DUPCHECK_CACHE` |
| radar | What changed in the last day on programs you hunt (scope, vendor releases, schema diffs) | engagements, `watch.json` | platform API | `INTIGRITI_TOKEN`, `LEASHED_RADAR_*` |
| radar-run | Cron entry point for radar | - | platform API | `LEASHED_DATA` |
| program-watch | Polls platform program lists, diffs against the last snapshot, ranks new programs into `notes/new-programs.md` | platform data, `program-filters.json` | platform API | `H1_API_*`, `INTIGRITI_TOKEN`, `LEASHED_PROGRAM_FILTERS` |
| lessons | Feed of closed-report outcomes by program and vulnerability class | `finding.yaml`, a `state.json` of report outcomes that you maintain | none | `LEASHED_DATA` |
| bootstrap-engagement | Creates `engagements/<slug>/` (scope, identity, rules, policy skeleton) from official program data; activates nothing | platform, handle | platform API | `H1_API_*`, `INTIGRITI_TOKEN`, `LEASHED_HANDLE_*` |
| make-engagements.py | Creates engagement folders from saved API snapshots | `programs/_raw/*.json` (you save them) | none | - |
| make-identity.py | Writes `identity.json` per engagement from saved snapshots | `programs/_raw/*.json` | none | `LEASHED_HANDLE_IT`, `LEASHED_HANDLE_YWH` |
| dash, dash_static/, dash_lib/ | Local read-only dashboard (serve on 127.0.0.1 or build a static copy) | repo files | none | `LEASHED_DATA` |
| dash-up | Idempotent background start/stop of the dashboard | - | none | `LEASHED_DATA` |
| saml-idp/ | Local SAML test IdP that runs in the toolbox container (you are the IdP) | `users.json`, SP metadata | target (browser carries the assertions) | - |
| toolbox-shell/ | `$SHELL` for an agent runner: runs each command inside the toolbox container | - | target (via chain) | - |
| vpn-watchdog | Probes the VPN exit through the chain, recreates the egress container on failure, fails closed | `active/selftest-echo` | target (echo host only) | `LEASHED_DATA` |

## Not published

report-status and submit-watch (they read the researcher's own submissions through logged-in browser profiles), bb-session, mail-latest, sms-latest, notify-human (personal account handling, mailbox/SMS/push access), a program-specific API client, `local/` (egress switching scripts for one program), opencyber and start-llm (local agent runner glue), caido-mcp (launcher for a third-party binary with a fixed path; set `LEASHED_CAIDO_MCP` instead). `gate-score` and `dupcheck` are published without any program-specific heuristics.

## Checks

`scripts/selftest-tools.sh` compiles the tools, runs `--help` and the built-in selftests, and runs the offline tools on `examples/` (coverage ledger, primitives, proxylog, JS bundle). It works on a scratch copy and leaves the repository unchanged. Tools that need a network, Docker or a platform account (gate-score, legacy-routes, radar, program-watch, apk-endpoints with jadx, gql-recover, saml-idp, vpn-watchdog) are checked for syntax and `--help` only. The newer behaviour is covered by the tests under `scripts/tests/`, which `scripts/selftest.sh` runs.
