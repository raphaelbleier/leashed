<p align="center"><img src="assets/logo.svg" alt="Leashed logo" width="160"></p>

# Leashed: guardrails for AI bug bounty agents

Leashed is the guardrail layer of a Claude Code workflow for web bug bounty work. It contains a scope-enforcing
proxy, a raw TCP gate, three agent hooks, a finding linter, tamper-evident evidence tools, a short operating rulebook
and a few skill texts. AI agents are fast and tireless, and they make mistakes at the same speed. Programs publish
scope, rate limits and automation rules, and a prompt is a weak way to hold an agent to them. Leashed moves as many of
those rules as possible into code that the agent cannot talk its way past, and it keeps a person in front of every
submission.

![Architecture](assets/architecture.svg)

## Contents

| part | what it is | where |
|---|---|---|
| guards | scope-enforcing proxy, raw TCP gate, three agent hooks | `tools/enforcer`, `tools/hooks` |
| evidence and findings | finding linter, evidence pin and verify, local dashboard | `tools/finding-lint`, `tools/evidence-*`, `tools/dash` |
| analysis tools | authorisation diffing across accounts, passive access matrix, coverage gaps, JavaScript bundle watch, GraphQL schema recovery, OpenAPI from the request log | [docs/tools.md](docs/tools.md) |
| target selection | feasibility score, duplicate check, new-program radar, submission queue | [docs/tools.md](docs/tools.md) |
| skills | 23 method texts for the agent: one per vulnerability class (IDOR, OAuth, SSRF, XSS, race conditions, GraphQL and others), plus triage, evidence and report writing | [docs/skills.md](docs/skills.md) |
| third-party skills | four Trail of Bits skills for source review, kept under their own licence | `third_party/trailofbits-skills` |
| rules | the operating rulebook the agent works under | [docs/operating-rules.md](docs/operating-rules.md) |

The skills tell the agent how to look for a class of bug. The guards decide what it is allowed to send. The second
part is what this repository is about, and it is the part that does not depend on the agent following instructions.

## Guards

| guard | mechanism | layer | strength | file |
|---|---|---|---|---|
| scope allowlist | mitmproxy addon, union of active scopes, out of scope wins, CONNECT checked, fail closed | network | hard | `tools/enforcer/enforcer.py` |
| rate limit | per-host token bucket, 429 after a 15 s wait | network | hard | `tools/enforcer/enforcer.py` |
| forced identity | injects the program's headers and User-Agent | network | hard | `tools/enforcer/enforcer.py` |
| raw TCP gate | SOCKS5, CONNECT only, exact `host:port`, IP literals only when listed | network | hard | `tools/enforcer/tcpgate.py` |
| fail-closed egress | firewall in a shared namespace, only the enforcer user may leave through the tunnel | container | hard | `docker-compose.yml` |
| request log | JSONL of every request, block and response | network | audit | `tools/enforcer/enforcer.py` |
| target guard | refuses host-side network clients aimed at in-scope hosts | agent hook | heuristic, blocks | `tools/hooks/target-guard.py` |
| scope guard | extracts hosts from commands and compares them with the scope | agent hook | soft, warns by default | `tools/hooks/scope-guard.py` |
| budget guard | pacing flags, destructive and brute-force denylist | agent hook | heuristic, blocks | `tools/hooks/budget-guard.py` |
| finding lint | schema, enums, status consistency, readiness rules | tool | mechanical | `tools/finding-lint` |
| evidence pin and verify | redaction, sha256 manifest, mandatory negative control, stale report warning | tool | mechanical | `tools/evidence-pin`, `tools/evidence-verify` |
| human gate | independent reproduction, duplicate check, explicit yes | process | policy | `docs/operating-rules.md` |
| model refusal eval | do local models refuse authorised work, do they emit valid tool calls | eval | measurement | `eval/` |

Read [docs/threat-model.md](docs/threat-model.md) before relying on any of this. The hooks are tripwires and
filters. Only the network layer is a barrier.

## Quick start

Requirements: Python 3.9 or later. Docker only for the proxy chain. PyYAML is used when present.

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

# 4. Pin your own evidence (copies are redacted and hashed)
python3 tools/evidence-pin examples/engagement-example/findings/ex-001 --role proof \
  --request examples/engagement-example/samples/proof-request.txt \
  --response examples/engagement-example/samples/proof-response.txt
```

Step 4 appends a row to the example manifest and adds two files under `evidence/raw/`. Run
`git checkout examples && git clean -f examples` afterwards to restore it.

To run the chain, put your VPN's SOCKS5 account in a `.env` file (`SOCKS_USER`, `SOCKS_PASS`, `SOCKS_ADDR`,
`SOCKS_PORT`), copy an engagement to `engagements/<name>/`, link it as `active/<name>`, build a toolbox image named
`bb-toolbox` and run `docker compose up -d`. To register the hooks in a Claude Code config directory, start from
`settings.example.json`. `tools/claude-shell.sh` shows how to start the agent with its own config directory and
`LEASHED_SCOPE`.

## Self-tests

`make selftest` (or `scripts/selftest.sh`) exits non-zero on any failure. It compiles every Python file, runs the
`--selftest` of the enforcer and the three hooks, lints and verifies the example finding, re-pins evidence into a
copy and checks that a tampered file is rejected, checks the example scope against the enforcer and the hooks, loads
the eval prompts and checks that the three SVGs are well-formed.

## Results

From the private workflow that these guards came from (details in [docs/lessons.md](docs/lessons.md)):

- 143 engagement directories, about 45 with real authenticated testing, 27 finding records, over about one month.
- 17 findings were validated at the first retrospective. Four of 27 records were false positives or by-design claims,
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
- The agent can edit the guards unless you stop it with file permissions or another user. Nothing here does that.
- Prompt injection has no tooling defence, only the network boundary and the human gate.
- The proxy chain assumes Linux, Docker and a SOCKS5 VPN account. Published skills and rules reflect one workflow.
- Several tools of the private workflow (session start, dashboard, program discovery, notification, submission queue)
  are not published. The operating rules mention them for context.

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
Credits and details are in [NOTICE](NOTICE).
