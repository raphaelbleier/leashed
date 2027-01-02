<p align="center"><img src="assets/logo.svg" alt="Leashed logo" width="160"></p>

# Leashed: guardrails for AI bug bounty agents

Leashed is the guardrail layer of a Claude Code workflow for web bug bounty work. It contains a scope-enforcing
proxy, a raw TCP gate, three agent hooks, a finding linter with a submit gate, evidence tools that detect accidental
change, a short operating rulebook and a set of skill texts. AI agents are fast and tireless, and they make mistakes at the same speed. Programs publish
scope, rate limits and automation rules, and a prompt is a weak way to hold an agent to them. Leashed moves as many of
those rules as possible into code that the agent cannot talk its way past, and it keeps a person in front of every
submission.

![Architecture](assets/architecture.svg)

## Contents

| part | what it is | where |
|---|---|---|
| guards | scope-enforcing proxy with opt-in capabilities, raw TCP gate, three agent hooks | `tools/enforcer`, `tools/hooks` |
| evidence and findings | finding linter and submit gate, evidence pin and verify, coverage check, local dashboard | `tools/finding-lint`, `tools/evidence-*`, `tools/coverage-gaps`, `tools/dash` |
| analysis tools | authorisation diffing across accounts, passive access matrix, coverage gaps, JavaScript bundle watch, known advisories for a detected stack, unclaimed dependency names, takeover triage, GraphQL schema recovery, OpenAPI from the request log | [docs/tools.md](docs/tools.md) |
| target selection | feasibility score, duplicate check, new-program radar and watch | [docs/tools.md](docs/tools.md) |
| callback receiver | a small Cloudflare Worker of your own for blind SSRF and stored XSS, off unless the program allows it | `oob-worker/`, `tools/oob`, [docs/oob.md](docs/oob.md) |
| skills | 24 method texts for the agent: one per vulnerability class (IDOR, OAuth, SSRF, XSS, injection, race conditions, GraphQL and others), plus triage, evidence and report writing | [docs/skills.md](docs/skills.md) |
| third-party skills | four Trail of Bits skills for source review, kept under their own licence | `third_party/trailofbits-skills` |
| rules | the operating rulebook the agent works under | [docs/operating-rules.md](docs/operating-rules.md) |

The skills tell the agent how to look for a class of bug. The guards decide what it is allowed to send. The second
part is what this repository is about, and it is the part that does not depend on the agent following instructions.

## Guards

| guard | mechanism | layer | strength | file |
|---|---|---|---|---|
| scope allowlist | mitmproxy addon: union of active scopes with ports and paths, out of scope wins, Host, SNI and destination must agree, private addresses only if listed, every error denies | network | hard for traffic through the chain | `tools/enforcer/enforcer.py`, `scope.py` |
| rate limit | token bucket per engagement and per host, 429 when the wait would pass 60 s | network | hard for traffic through the chain | `tools/enforcer/enforcer.py` |
| forced identity | sets the program's headers and User-Agent | network | hard for traffic through the chain | `tools/enforcer/enforcer.py` |
| race burst | off unless the scope file quotes the policy; at most 20 requests, then a cooldown | network | hard cap | `tools/enforcer/gates.py` |
| scanner tripwire | without the capability, at most 300 distinct paths per host in 10 minutes | network | partial: slow or repetitive scans pass | `tools/enforcer/gates.py` |
| callback payload filter | refuses payloads that name a known callback service, or your receiver without a live token | network | best effort: encodings get past | `tools/enforcer/gates.py` |
| raw TCP gate | SOCKS5, CONNECT only, exact `host:port`, IP literals only when listed | network | hard for traffic through the chain | `tools/enforcer/tcpgate.py` |
| fail-closed egress | firewall in a shared namespace, only the enforcer and Caido's DNS may use the tunnel | container | hard for the containers | `docker-compose.yml` |
| request log | JSONL of every request (written before forwarding, else refused), block and response, secrets in URLs redacted | network | audit, a local file the host user can edit | `tools/enforcer/enforcer.py` |
| target guard | refuses host-side network clients aimed at in-scope hosts and docker routes around the toolbox | agent hook | heuristic, blocks | `tools/hooks/target-guard.py` |
| scope guard | extracts hosts from commands and compares them with the scope | agent hook | soft, warns by default | `tools/hooks/scope-guard.py` |
| budget guard | scanner capability, pacing flags, destructive and brute-force denylist | agent hook | heuristic, blocks | `tools/hooks/budget-guard.py` |
| finding lint and submit gate | schema, status rules, and for `ready`: fresh duplicate check, reproduction run, control evidence, impact and by-design records | tool | mechanical: presence and consistency, not truth | `tools/finding-lint` |
| evidence pin and verify | redaction, sha256 manifest, mandatory negative control, stale report warning | tool | detects accidental change, not deliberate edits | `tools/evidence-pin`, `tools/evidence-verify` |
| coverage check | declared surface x class cells need a ledger row or a waiver with a reason | tool | mechanical | `tools/coverage-gaps` |
| human gate | independent reproduction, duplicate check, explicit yes | process | policy | `docs/operating-rules.md` |
| model refusal eval | do local models refuse authorised work, do they emit valid tool calls | eval | measurement | `eval/` |

Read [docs/threat-model.md](docs/threat-model.md) before relying on any of this. The hooks are tripwires and
filters. Only the network layer is a barrier, and only for traffic that goes through it.

## Quick start

Requirements: Python 3.9 or later and PyYAML (without it, capabilities stay off in the hooks). Docker for the proxy
chain and its flow tests, Node.js for the callback receiver.

```bash
git clone <this repository> leashed && cd leashed

# 1. Run every check (self-tests, example engagement, lint, evidence, SVGs)
make selftest

# 2. Lint and verify the example finding
python3 tools/finding-lint examples/engagement-example/findings/ex-001
python3 tools/evidence-verify examples/engagement-example/findings/ex-001

# 3. Ask the hooks about commands against the example scope
export LEASHED_SCOPE=examples/engagement-example/scope.yaml
python3 tools/hooks/scope-guard.py --check 'curl https://app.example.com/'      # no offenders
python3 tools/hooks/scope-guard.py --check 'curl https://evil.test/'            # offender listed
python3 tools/hooks/budget-guard.py --check 'curl -X DELETE https://app.example.com/a'   # action: block

# 4. Check a scope file, and see what the submit gate still wants
tools/scope-lint examples/engagement-example/scope.yaml
tools/finding-lint --gate examples/engagement-example/findings/ex-001    # exit 1: the example's dates are old

# 5. Pin your own evidence (copies are redacted and hashed)
python3 tools/evidence-pin examples/engagement-example/findings/ex-001 --role proof \
  --request examples/engagement-example/samples/proof-request.txt \
  --response examples/engagement-example/samples/proof-response.txt
```

Step 5 appends a row to the example manifest and adds two files under `evidence/raw/`. Run
`git checkout examples && git clean -f examples` afterwards to restore it.

To run the chain, put your VPN's SOCKS5 account in a `.env` file (`SOCKS_USER`, `SOCKS_PASS`, `SOCKS_ADDR`,
`SOCKS_PORT`), copy an engagement to `engagements/<name>/`, link it as `active/<name>`, copy
`tools/enforcer/operator.example.yaml` to `data/enforcer/operator.yaml` and keep the hosts you use, run
`mkdir -p data/toolbox-out`, build a toolbox image named `bb-toolbox` and run `docker compose up -d`. To register the hooks in a Claude Code config directory, start from
`settings.example.json`. `tools/claude-shell.sh` shows how to start the agent with its own config directory and
`LEASHED_SCOPE`.

## Self-tests

`make selftest` (or `scripts/selftest.sh`) exits non-zero on any failure. It compiles the Python files, runs the
`--selftest` of the enforcer and the three hooks, the tests under `scripts/tests/`, lints and verifies the example
finding, re-pins evidence into a copy and checks that a tampered file is rejected, checks the example scope against the
enforcer and the hooks, loads the eval prompts and checks the SVGs. The enforcer flow tests need Docker and the callback
receiver tests need `npm ci` in `oob-worker/`; without them the script prints `SKIPPED`. CI runs both
([.github/workflows/check.yml](.github/workflows/check.yml)).

## Upgrading from an earlier checkout

The network layer is stricter than before. Do this before the next session.

1. Run `tools/scope-lint engagements/*/scope.yaml`. An entry the enforcer cannot read now disables its whole
   engagement. Move free text from the lists to `scope_notes`, remove `?` queries from entries (`out_of_scope` takes wildcards anywhere, such as `shop.*`) and give
   `rate_limit_rps` a positive number.
2. Only ports 80 and 443 are allowed by default. Name others in the entry (`host:8443`) or in `rules.ports`.
3. Copy `tools/enforcer/operator.example.yaml` to `${LEASHED_DATA:-./data}/enforcer/operator.yaml`. Platform and
   infrastructure hosts are no longer built in, so without the file they get 403. They are reachable on 443 only.
4. `/bb/engagements` is read-only in the toolbox. Run `mkdir -p data/toolbox-out` and let scripts write to `/bb/out`.
5. Recreate the containers: `docker compose up -d --force-recreate`. The enforcer now refuses to start if its addon
   does not load.
6. Scanners such as nuclei or ffuf need the `scanner` capability. The hooks also refuse `docker exec -u`, other
   containers as a way out, and a `LEASHED_SCOPE` that names a missing file.
7. Logged URLs have codes, tokens and session values redacted, so `authz-diff` cannot replay those parameters from the
   proxy log. Use `--source caido` for such requests.
8. `status: ready` now runs the submit gate (`gate.yaml`, `dupcheck.txt`, `poc-run-fresh.txt`, see
   [docs/tools.md](docs/tools.md)). Closed findings need `counterevidence`.
9. `coverage-gaps` counts a negative result only with an evidence reference that exists, and `evidence-verify` fails a
   manifest whose control equals its proof. Re-pin such pairs with `--identity`.

## Results

From the private workflow that these guards came from (details in [docs/lessons.md](docs/lessons.md)):

- 143 engagement directories, about 45 with real authenticated testing, 40 findings, between 17 November
  2026 and 2 January 2027.
- 17 findings were validated at the first retrospective. Four of the 40 findings were false positives or by-design claims,
  and the independent reproduction caught all four before submission. Submitted reports still drew duplicate,
  informative and not-applicable closures.
- 13 of 17 validated findings were one pattern: an identity denied on the primary path and allowed on a sibling path.
- One runaway loop sent about 317 requests in four minutes. The rate limiter held it at the configured rate and the
  stop rule ended the session.
- No bounty had been received when this was written. Nine of 17 validated findings waited on platform or program
  state.

These numbers describe one researcher and one agent setup. They are not a benchmark.

## Limitations

- The scope guard warns by default. The call has already run when you read the warning.
- Hooks read command text. They cannot see what a script file does.
- The agent can edit the guards and the scope files unless you stop it with file permissions or another user. Nothing
  here does that. The toolbox sees the engagements read-only, the host does not. A capability's policy quote is not
  checked against the policy page.
- Prompt injection has no tooling defence, only the network boundary and the human gate.
- The proxy chain assumes Linux, Docker and a SOCKS5 VPN account. Published skills and rules reflect one workflow.
- Session start, mail and SMS reading, notification and the queue of your own submissions are not published. The
  operating rules mention some of them for context.
- The callback receiver is tested locally only; deploying it is a manual step. The injection skill has not been tried
  against a lab.

## Responsible use

Test only assets that a program lists as in scope, with accounts you own, within its rules. Read the program's policy
for automation, scanner and AI clauses and follow them. Do not bypass WAF, bot protection or captchas. Do not read,
change or delete other people's data. Stop on repeated 403 or 429 from the target. Do not file a report that a person
has not read and approved. Leashed gives no permission to test anything. The licence has no bearing on a program's
rules. See [SECURITY.md](SECURITY.md) to report a guard bypass.

## Citation

If you use Leashed in research, cite it as in [CITATION.cff](CITATION.cff).

## Licence

Apache License 2.0, see [LICENSE](LICENSE). Copyright 2026 Raphael Bleier. Thirteen skills are adapted from
Claude-BugHunter under CC BY 4.0, and the directories under `third_party/trailofbits-skills` are CC BY-SA 4.0.
The fingerprint list in `tools/takeover-check` is a CC BY 4.0 subset of
can-i-take-over-xyz. Credits and details are in [NOTICE](NOTICE).
