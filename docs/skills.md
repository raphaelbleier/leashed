# Skills

Every skill is reference text for a person or an agent. None of them runs by itself. Commands in them are examples to adapt under the rules in [operating-rules.md](operating-rules.md): own accounts only, no scanners, no brute force, no out-of-band callback services unless the programme allows them.

| Skill | Purpose | Origin | Licence |
|---|---|---|---|
| hunt-high | Method for High/Critical findings on a live programme: policy gate, authz matrix, sibling sweep, stop rules | Original | Apache-2.0 |
| hunt-advanced | State, second-parser and setup-heavy tactics (workflow desync, plan state machines, second-order authz, parser differentials, ORM filter leaks) | Original; cites public research by link | Apache-2.0 |
| hunt-ai-agents | Authorisation bugs in AI assistants, agents, RAG and MCP servers, proven in-band | Original; cites public research by link | Apache-2.0 |
| hunt-injection | SQL, NoSQL, template, command, XXE, path and deserialization injection with harmless discriminating probes; not lab-tested | Original; cites public research by link | Apache-2.0 |
| hunt-chains | Gadget taxonomy and catalogue of chain shapes for turning Lows into High/Critical | Original; cites public write-ups by link | Apache-2.0 |
| hunt-identity-tenancy | SSO/SAML/SCIM, account linking, invites, stale credentials, tenant routing | Original; cites public research by link | Apache-2.0 |
| hunt-integrations | Trust the product extends to apps, webhooks, SDKs, public repos and dangling subdomains, with hard limits | Original | Apache-2.0 |
| authz-source-audit | Control-driven authorisation audit of readable server source; outputs a matrix of suspects to verify live | Original; ideas credited in its sources line, no text copied from them | Apache-2.0 |
| hunt-idor | IDOR/BOLA: positive control first, mandatory variant sweep | Adapted from Claude-BugHunter hunt-idor | CC BY 4.0 |
| hunt-api-misconfig | Mass assignment, prototype pollution, verb tampering, exposed API specs | Adapted from Claude-BugHunter hunt-api-misconfig | CC BY 4.0 |
| hunt-ato | Account-takeover taxonomy and chains | Adapted from Claude-BugHunter hunt-ato | CC BY 4.0 |
| hunt-auth-bypass | Authentication bypass: legacy protocols, SAML, hidden login paths | Adapted from Claude-BugHunter hunt-auth-bypass | CC BY 4.0 |
| hunt-business-logic | Business-logic flaws, rate-limit trust proof, webhooks, mail header injection | Adapted from Claude-BugHunter hunt-business-logic | CC BY 4.0 |
| hunt-cors | CORS misconfiguration and XSSI, proven in a browser | Adapted from Claude-BugHunter hunt-cors | CC BY 4.0 |
| hunt-graphql | GraphQL authz, introspection fallbacks, alias batching | Adapted from Claude-BugHunter hunt-graphql | CC BY 4.0 |
| hunt-jwt-crypto | JWT forgery modes and key confusion, one hand-built token each | Adapted from Claude-BugHunter hunt-jwt-crypto | CC BY 4.0 |
| hunt-mfa-bypass | MFA/2FA bypass patterns, passkey binding, sibling login hosts | Adapted from Claude-BugHunter hunt-mfa-bypass | CC BY 4.0 |
| hunt-oauth | OAuth/OIDC redirect_uri, state, PKCE and claim-binding checks | Adapted from Claude-BugHunter hunt-oauth | CC BY 4.0 |
| hunt-race-condition | Race-condition reference text (single-packet attack background) | Adapted from Claude-BugHunter hunt-race-condition | CC BY 4.0 |
| hunt-ssrf | SSRF with in-band proof only | Adapted from Claude-BugHunter hunt-ssrf | CC BY 4.0 |
| hunt-xss | XSS, blind/stored proof without callback services | Adapted from Claude-BugHunter hunt-xss | CC BY 4.0 |
| triage-validation | Seven-question gate before any report is written | Original; restates ideas of three Trail of Bits brocards in new words | Apache-2.0 |
| report-writing | Report structure, title formula, CVSS argument per metric | Original | Apache-2.0 |
| evidence-hygiene | Capture and redact evidence: markers instead of real data | Original | Apache-2.0 |
| differential-review (third_party/trailofbits-skills/differential-review) | Security-focused review of PRs and diffs with blast radius and history | Trail of Bits skills, copied with changes (see ATTRIBUTION.md in each directory) | CC BY-SA 4.0 |
| regression-hunt (third_party/trailofbits-skills/regression-hunt) | Coordinated hunt for regressions across PRs and commits, with stage skills and scripts | Trail of Bits skills, copied with changes (see ATTRIBUTION.md in each directory) | CC BY-SA 4.0 |
| variant-analysis (third_party/trailofbits-skills/variant-analysis) | Find other instances of a bug already found, with Semgrep and CodeQL templates | Trail of Bits skills, copied with changes (see ATTRIBUTION.md in each directory) | CC BY-SA 4.0 |
| semgrep-rule-creator (third_party/trailofbits-skills/semgrep-rule-creator) | Write and test custom Semgrep rules | Trail of Bits skills, copied with changes (see ATTRIBUTION.md in each directory) | CC BY-SA 4.0 |

## Notes

- Skills under `skills/` are part of Leashed (Apache-2.0) unless the table says otherwise. The Claude-BugHunter adaptations stay under CC BY 4.0 (credit header inside each file, upstream notice and licence in `third_party/claude-bughunter/`). The Trail of Bits copies stay under CC BY-SA 4.0 (licence and attribution file in each directory under `third_party/trailofbits-skills/`); ShareAlike applies to those directories, not to the rest of the repository.
- Skills mention tools, notes and work files from the private setup they were written in. The tools listed in [tools.md](tools.md) are published; `tools/mail-latest`, `tools/sms-latest`, `tools/notify-human`, `tools/bb-session`, the `notes/` and `work/` files (`notes/primitives.md`, `notes/idp-kit.md`, `work/policy.md` and similar), `rules-current.md` and the `docs/verification/` test logs are not. Read those as descriptions of a step to do by hand or with your own tooling.
- Links to third-party research and public write-ups are citations; the linked material is not included.
