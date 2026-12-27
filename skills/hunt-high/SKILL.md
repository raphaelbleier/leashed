---
name: hunt-high
description: Methodology for High/Critical bug bounty findings on a live program - policy gate, 15-min feasibility gate, crown-jewel map, changelog/advisory/source hypothesis sources, authz matrix with positive controls, mandatory sibling-path sweep after every denial and hit, tier-gate and second-client passes, candidate ledger with proof levels, chaining via gadget tags, stop rules, deterministic validators, independent reproduction. Use at the start of every engagement and whenever choosing what to test next.
---

# Hunt for High/Critical

Lows turn up on the way. Don't go looking for them. Effort goes into authentication, authorization, tenancy and business logic. Scanner-class issues (headers, banners, versions, self-XSS, rate limits on non-sensitive endpoints) are not the goal.

Our track record (docs/lessons.md): 13 of 17 validated findings were **the same identity denied on the primary path but allowed on a sibling path**, and 7 of 10 SaaS findings sat in features shipped in the last ~12 months. Hits came within ~1 h on targets that paid at all. This skill is built around that.

Later update (docs/lessons.md): ~570 single-request matrix cells (Program A ~330, Program B ~135, Program C ~85, Programs D and E ~20) found nothing. All three L3s that day were **state or lifecycle bugs**: an object created by one actor or in one state, then acted on in another. Sibling replay is also what other hunters run first, so its hits come back as duplicates. Treat the matrix as the baseline and put the hunting time into state (§3c).

Work products live in `engagements/<slug>/work/` (`policy.md`, `surface.md`, `authz-matrix.md`, `hypotheses.md`, `coverage.tsv`, evidence) and `findings/<id>/` (validated only).

## 0. Policy gate (before the first request)

Read `rules-current.md` and `scope.yaml`, then write `work/policy.md` with:
- the out-of-scope list and the excluded vulnerability classes, copied verbatim (that is where findings get closed as Informative).
- automation and scanner clauses. If banned: manual-speed single requests, no ffuf/nuclei-style tools.
- AI rules: disclosure mandated? AI-written text banned (then the user writes the prose)? AI features in scope (only then AI/prompt-injection/MCP testing)?
- required headers and accounts, test-data rules (sandbox only, max orgs, no real payments).
- reward grid: which classes pay High/Critical here. Spend the time there.

Stop and ask the user if anything is unclear.

## 0.5 Feasibility gate (15 min max, before any test traffic)

All five must hold, or park the target with a one-line reason in `work/policy.md` and pick another:
1. **Accepts submissions now:** program open (not paused, suspended, "taking a break"), and our own capacity is free (`tools/report-status`; Bugcrowd: no other report pending; Intigriti: new-researcher cap; YWH: credits, Medium+ expected). A finding we can't submit is worth little.
2. **Signup works from the VPN egress** with a platform alias or Proton alias. Captcha solvable headed = OK. SMS/KYC/selfie/national ID/business-email screen/"contact sales" = park.
3. **A second, lower-role user can be added** on the free or trial tier (invite works for our aliases, role picker exists without a paid plan). Better: 3 roles (admin, limited/custom, viewer/guest) plus a second tenant. One user per tenant is a downgrade, not a park, if a second tenant B is possible and the program pays cross-account, money or anon classes: hunt B-vs-A, anon and state there.
4. **The logged-in app's hosts are in the listed scope:** load the app once, compare the hosts it calls with `scope.yaml`. Core API hosts missing = stop.
5. **Free/trial only:** no paid plans. If the crown jewels sit only behind a paid tier, note it and move on (see 1d for what you can still test).

**Setup blocker != park.** If the gate fails only on setup (OAuth-only signup, waitlist, invite mail not arriving, connection dropped from the VPN, an app host whose scope status is unclear), write the legal unblock path into `work/policy.md`: a human captcha step, an own test IdP (`notes/idp-kit.md`), another signup method, a different alias domain, a retry after VPN rotation, a scope question to the program sent by the user. Note its cost and send it to the lead in one message. Park only when no legal path exists or the lead says park. Never: widen scope, bypass bot checks, or pay.

Also note duplicate pressure: program age, resolved count, disclosed reports. On programs older than ~3 years, deprioritise obvious-name endpoints and hunt in new features.

## 1. Map the crown jewels and trust boundaries

Write `work/surface.md`. Browse every role you hold through playwright-cli so Caido records the traffic, then build the map from Caido history (`caido_list_requests`, `caido_get_sitemap`) and the JS bundles (`tools/jswatch`):
- **Money and data:** payments, credits, coupons, refunds, invoices, PII, documents, exports.
- **Tenancy and roles:** org/workspace/project IDs, role levels, custom roles and denies, invite/share flows, guest and anonymous paths.
- **Identity:** signup, login, SSO/OAuth/SAML/SCIM, password reset, email change, MFA, sessions, tokens, account linking (see `hunt-identity-tenancy`).
- **Secret-bearing objects:** integrations, webhooks (signing secrets), API keys, OAuth apps, SSO config, agent/proxy credentials, export links. Ask for each: can a lower role read it unmasked anywhere?
- **Admin functions,** including ones in the JS but hidden in the UI. Admin-only settings that have a per-project twin.
- **Files and fetchers:** upload, import, preview, render, download by ID, webhooks, URL fetchers (SSRF).
- **AI/agent/MCP features** (only where the program lists them in scope): load `hunt-ai-agents` before testing them.

Per item: object ID type (sequential, UUID, leaked), where authorization is decided, APIs the UI never calls. Tag the crown-jewel lines `[cj:idor,authz]` with the classes to test on that surface (`tools/coverage-gaps <slug> --check` wants a ledger row for every surface x class cell, and fails on a bare `[cj]`).
- **Permission tree:** find the calls that ship the permission model (`permissions`, `menus`, `routes`, `userRouteAuth`, `role_permissions`, `acl`, `abilities`, `features`, `bootstrap`, `me?include=permissions`). Save every permission key and the route/component it gates in `work/perm-tree.md`. Each key the low role lacks is a matrix row: find the API call that key's component makes (jswatch) and call it as the low role. Opening hidden modules in our own browser: `hunt-advanced` T10 §2b.
- **Dashboard products** (Grafana, Kibana, Metabase, Superset and similar): before logging in, read the boot data on the login page and the public settings endpoints; they often list orgs, plugins, auth providers and feature flags.
- **Pre-auth framework routes:** for the detected stack, test only the named built-in routes (Spring actuator, Symfony `_profiler`, `rails/info`, Django `__debug__`, `tools/advisory-feed --stack` output), one request each. No route lists beyond them.

### 1b. Hypothesis sources beyond the UI

- **Feature diff:** changelog, "what's new", release notes, docs updated in the last 12 months. New permission models (ABAC, project vs org roles), new resource types, new token types, AI/agent/MCP features, SDK/agent management. Fine-grained authz lags there. **Test the newest in-scope feature first, before the core objects.** Program A spent ~330 cells on core org/project objects, and its newest features stayed in "untested leftovers".
- **Doc-claim table** (docs vs implementation gaps are still scarce; authz sweeps per endpoint are not): `tools/docs-grab search` the permission sentences ("only owners can", "viewers cannot", "Business plan", "limit N per workspace"). One row per sentence in `work/claims.tsv` (claim, source URL, role, request, result, evidence-ref; link to `coverage.tsv`). The model proposes the request, a script compares probe with baseline (status, JSON key set, hash of the normalised body). Run it as exactly the lower role/plan the sentence names, positive control with the allowed role. Mismatch = candidate, and the quoted sentence is the "Why this is not intended" line.
- **Advisories and fix bypasses:** the vendor's security advisories, GHSA/CVE entries, disclosed reports on the program. For each fixed bug: root cause, then test the sibling the patch missed (other verb, other resource type, other client).
- **Vendor GitHub:** SDKs, CLIs, Terraform providers, API specs (OpenAPI/GraphQL schema) list endpoints the web UI never calls.
- **Open-source shortcut** (product is open core or self-hostable; best hit rate, 2 of 3): diff permission/ACL code between the last two releases; grep routes for handlers missing the permission helper their siblings use; read the project's own tests for intended behaviour; confirm on our own hosted instance or cloud tenant only.
- **Tools for 1b:** `tools/advisory-feed` (GHSA authz-CWE feed) -> `differential-review`/`variant-analysis`/`regression-hunt` + Opengrep rules (`rules/authz/README.md`) and `authz-source-audit` for source; `tools/proxylog2openapi` -> `tools/authz-diff --spec`; `tools/jswatch --refetch` recovers source maps; `tools/gql-recover` (low-rate clairvoyance) only where the program allows; Caido `caido_race_pipeline` for races (raw socket tool removed).

### 1c. Second-client surfaces

The same object rule must hold on every client. List and test: public API vs internal API, old API versions, mobile API (`tools/apk-endpoints` on current and older APKs, offline), CLI/SDK, MCP server, integration tokens (Zapier-style), email-in, websocket events. Endpoints the current client no longer calls are prime candidates.

- **Legacy routes (archive.org):** `tools/legacy-routes <slug>` lists historical 200 paths of the in-scope hosts that today's client, OpenAPI and proxylog no longer know (`work/legacy-routes.md`, no target traffic). Per route one request each: anon, A, B (B against A's object id), control = the modern path denies the same. Log every `Set-Cookie`/token in the responses; a guest or partial token that appears is replayed on the modern API and on one write of our own object. Cap 30 per host, no fuzzing.

### 1d. Tier-gate pass (free/trial only)

List features above our tier (Business/Enterprise, SSO, SCIM, audit log, approvals, custom roles, higher limits). For each, call its API from our free/trial account. A paid feature the API serves to a lower tier is its own finding when the program counts it (business impact, not just "UI hid a button"). Never buy a plan to test.

## 2. Authz matrix and candidate ledger

**`work/authz-matrix.md`**: subject x object x action. Subjects: A-owner, A-admin, A-limited/custom (with an explicit deny where supported), A-viewer/guest, A-removed (tokens kept from before removal), B-owner (other tenant), anon. Objects: the crown-jewel objects from §1. Actions: read, list, create-into, update, delete, plus object actions (rotate, test, export, share, invite). Cell = `allowed` / `denied` / `untested` / `BUG`.
- **Positive control first:** the owner's request must succeed with the exact same request shape before a denial for a lower subject means anything.
- **Writes before reads:** state-changing actions are the larger share of disclosed BOLA (41.7% vs 36.9%) and score higher (I:H). Test update/delete/create-into first.
- Inconsistency is the signal, not a single 200: same subject, same object, different path or action, different answer.
- **Depth with 2-3 routes:** once a high-value entry point turns up, go deep on it, but keep two or three mechanically different routes to the same impact alive (other transport, other object type, other state) instead of re-running one route with small tweaks. A route marked done is reopened only with a new mechanic, not as a retry.

**`work/hypotheses.md`** is the candidate ledger. Columns: id, hypothesis, asset, impact if true, guard evidence (where the check lives), minimal witness (the one request that proves it), **proof level**, status.
- L0 idea, L1 surface confirmed (endpoint exists, reachable by the subject), L2 guard located (we know where the check is and whether it runs before the side effect), L3 bypass confirmed with own accounts and a negative control, L4 validator + independent reproduction passed.
- A guard that runs after the side effect, or only in the UI, does not count as a guard.
- **Re-rank after each closed row.** Drop, add and reorder the open rows from what that result taught about the guard. After two failed variants of one approach, change the approach (layer, transport, identity), not the parameter.
- **Delegated tests** return one coverage row per surface x class with outcome and evidence-ref. A missing outcome is `needs_follow_up`, never `no_issue_found`.
- Keep two short lists at the bottom: **validated secure** (what was tested and held) and **attempted, failed** (so nobody re-tests it).
- **Closing a lead:** an L1/L2 line is closed only by (a) a test with a result, (b) a by-design quote from docs or a UI string (`tools/docs-grab search`), or (c) `parked: needs <exact precondition>`. "Likely/probably by design" without a quote leaves it **open**. Open leads go to the top of the next session's brief and get tested before any new matrix cells.
- **Re-examine an unproven negative once** before closing it: if it rests on a single probe or on inference (no request against a control we set up), run one more probe by a mechanically different route (other transport, other request shape, other state) and only then close it.
- **Setup-heavy cells are not optional.** "Needs a throwaway object / second org / a wait / an expiry" is the cost of the test, not a reason to skip it. Build the fixture (own accounts, free tier) or write exactly what is missing.

**Passive candidate queue:** run `tools/access-gaps <slug>` after every browse session with A and B, before choosing the next tests. Its route matrix gives refused-only and single-identity routes (matrix rows), and its object-flow report gives producer→consumer id triples for `hunt-idor` step 0. Zero extra requests.

**`work/coverage.tsv`** is the coverage ledger, one row per surface x class tried: `surface<TAB>class<TAB>outcome<TAB>evidence-ref<TAB>date`, outcome one of `reported`, `no_issue_found`, `ruled_out`, `not_applicable`, `needs_follow_up`, `waived:<reason>`. Evidence-ref is a proxylog ts, `caido:<id>`, a file in the engagement such as `work/test-log.md:<line>`, a quoted docs sentence or a URL. A negative outcome counts as tested only with an evidence-ref that exists. A `needs_follow_up` row carries its reason in that column. Format and checker: `tools/coverage-gaps --help`.

Rank by impact: (1) cross-tenant/cross-account read/write of sensitive data and ATO; (2) money and business logic; (3) privilege escalation in a tenant, admin function exposure; (4) SSRF to internal (metadata only where allowed); (5) stored XSS in privileged or cross-user context.

## 3. Test differentially (A / B / anon)

- Replay every state-reading or state-changing request of A as the lower role, as B and without auth: `caido_send_request` per identity, `caido_diff_responses`, `tools/authz-diff` with profiles A-admin / A-lowrole / A-viewer / B-other-tenant / anon. The Autorize plugin runs the same matrix passively in the Caido UI.
- Swap IDs in path, query, body, headers and GraphQL variables. Try tenant headers (`X-Org-Id` style) mismatched with the token.
- Own accounts and data only. Cross-account proof uses B's objects.

### 3b. Sibling-path sweep (mandatory after every denial AND every hit)

A denial means "the check exists here", not "the object is safe". A hit means "this check is broken", so its siblings likely are too. Also run the field-level diffs (v1 vs v2, API keys vs rendered UI, pagination limits) from `hunt-idor` step 3. For the same subject and object, call:
- [ ] **secret siblings:** `/settings`, `/decrypted_settings`, `/credentials(/all)`, `/secrets`, `/config`, `/keys`, `/tokens`, `/history`, `/audit`, `/preview`, `/download`, `/export`
- [ ] **list vs detail:** collection, search, autocomplete, export, GraphQL connection vs the single-object route
- [ ] **verbs:** PUT vs PATCH vs POST/method-override, partial vs full update
- [ ] **generic vs dedicated API:** properties/fields/metadata/custom-attribute APIs, admin API vs settings API, token-minting route
- [ ] **action endpoints on an object the subject cannot read:** re-auth, regenerate, rotate, test-connection, duplicate, clone, restore, transfer, delete; create-into a foreign parent
- [ ] **versions:** v1/v2/beta, `/internal/` vs public, legacy routes
- [ ] **transports:** REST, GraphQL (batch, `node(id:)`), websocket events, MCP tools, mobile API, CLI/SDK
- [ ] **bulk:** bulk/batch endpoints, import, export, async jobs and their result URLs
- [ ] **lifecycle states:** the object archived, soft-deleted, removed, revoked, expired, transferred; the subject removed, demoted, invite revoked. Do tokens, sessions, keys, webhooks, shares and scheduled jobs created before still work?
- [ ] **client-side-only check:** replay the subject's own token straight to the backend
- [ ] **advisory vs enforcing call:** one call says `allowed:false`, another one does it anyway

Record every result in the matrix, and each surface x class closed in `work/coverage.tsv` with its evidence-ref. After a confirmed finding, run `tools/coverage-gaps <slug> --siblings <class> <route>` (needs `work/access-gaps.json` from `tools/access-gaps`) for the routes not yet tested for that class. Build the sibling list from the JS bundle or the shipped GraphQL operations, not from guessing.

Budget the replay matrix at about 45 min (or ~150 cells), whichever comes first. Then move on to §3c even if cells are left: write them down as untested.

### 3c. State and lifecycle (start within the first 60 min of authenticated time)

Don't wait for a clean sweep. Pick 1-2 tactics from the `hunt-advanced` triage table and run them inside the 90-min window, not after it (log them as ADV-T<n>). A minimum per target, using own objects:
- [ ] **creator/actor swap:** an object created by actor X (app secret, admin, API key, integration, other role), then acted on by actor Y. Who may cancel, approve, edit, delete it?
- [ ] **flag/state swap:** every boolean or state field on a money/permission object (enabled, archived, restricted, visible, converted, expired): does each consuming endpoint re-check it?
- [ ] **transition after the check:** demote, remove, convert, transfer or downgrade the subject/object, then reuse what it produced before (tokens, exports, schedules, shares, invites)
- [ ] **writes in the second transport:** each denied UI write, replayed over the API key, GraphQL, mobile API and MCP
Proof is a before/after read-back, not a 200.

## 4. Chain primitives (gadget tags)

A Low alone rarely pays. Every primitive that didn't pay goes into `notes/primitives.md` as one line, ending with a **gadget tag** that names what would unlock it: `| needs: <missing gadget>` (e.g. `needs: open redirect on IdP`, `needs: any VIEWER read bypass in a demo org`, `needs: CSRF bypass`). At session start, grep `needs:` for anything the current target provides.

| primitive | + gadget | = impact |
|---|---|---|
| IDOR read of email/reset token/internal ID | reset or email-change flow | ATO |
| open redirect | lax OAuth `redirect_uri` | code/token theft |
| CORS with credentials | sensitive JSON endpoint | cross-origin data theft |
| self-XSS | login CSRF or cache keying | XSS on the victim |
| token survives removal | role escalation or long-lived scope | persistent ex-member access |
| low role reads secret config | the secret signs/authenticates something | forgery / integration takeover |
| race on coupon/credit/invite | money or seat limit | monetary or limit bypass |
| SSRF | internal admin / metadata (only if allowed) | internal access |

Write each candidate chain into `hypotheses.md` and test the missing link.

Full method: load `hunt-chains` (gadget taxonomy, 36 public chain shapes, 45-min box per missing link) and `hunt-integrations` for app/webhook/SDK/CI trust. Tag lines with `{gives: ...; needs: ...}` and run `tools/gadget-index --program <slug>` at session start and before stopping.

## 5. Triage kill (early and cheap)

Run `triage-validation` as soon as a candidate reaches L3. Kill or park when it is excluded or a known-informative class, needs a victim action the program doesn't accept, needs another user's data you can't show with own accounts, is documented or by-design behaviour, or is an obvious duplicate (obvious-name endpoint on an old program, a known vendor-stack class). Do a disclosed-reports/known-class check before writing. One-line reason in `hypotheses.md`, move on.
- If your own notes already say "triage risk: the admin can see/revoke it in the UI", treat that as the expected triager answer. Before submitting, either find a doc or UI promise it contradicts, or chain it to an impact the admin control does not cover. Otherwise log it as a primitive.
- **Time to submit:** on HOT/WARM programs (`tools/dupcheck`) pre-draft the report during validation, run the independent reproduction in parallel with asking the user, and aim for L3 to filed in under 4 h. A queue item STALE after 3 days gets `tools/dupcheck` re-run before anything else. Save the dupcheck output as `findings/<id>/dupcheck.txt`; submit-watch lists a finding as ready only with it.
- Kill fast, but kill **findings**, not **leads**: "probably by design" stops a write-up, not a test (see §2, closing a lead).

## 5b. Stop rules

- Role setup not working after **20 min**: park, log the blocker.
- **90 min** of authenticated testing without an inconsistency in the matrix: log the untested cells and leftovers in `hypotheses.md`, switch target. The 90 min must include §3c. Before switching, run the **exit checklist** (≤15 min, no new traffic classes): every L1/L2 lead is closed per §2 or parked with its exact precondition; the §3c minimum ran at least once; `tools/coverage-gaps <slug> --check` exits 0 (every declared `[cj:classes]` cell has a row; a cell left open is `needs_follow_up` with its reason or `waived:<reason>`); `tools/gadget-index --program <slug>` was run and each open need has a NEED-SEARCH line (`hunt-chains` §3); the next-session plan names the top 3 tests as exact requests. Without this, report the session as "incomplete", not "target exhausted".
- **Environmental failure** (TLS error, proxy/chain down, tool or permission error): one retry at most, then stop that line of work and hand the user one copy-pasteable command or step (`tools/notify-human`, generic text). Never hunt for a way around it.
- Enforcer 403/429, any target 429 or IP block, or a second target block page: stop the session (docs/operating-rules.md).
- A single target WAF/bot block page (HTML 403, "Access blocked") on one payload: drop that payload class for the target. No variants, encodings or retries of it, because that would be WAF bypass. Log it and continue only with work that does not send that class (plain authz/state requests with normal bodies). A JSON 403 from the app's own authz check is a test result, not a block. Don't probe XSS/SSRF on a WAF/bot-protected front before the authz and state work is done.

## 6. Deterministic validator per class

No validator, no report. Each finding gets a script under `findings/<id>/` that reproduces from scratch through the chain and decides without an LLM. Same shape as `notes/templates/poc.py`: BASELINE (the documented control works on the primary path, e.g. low role 403), BYPASS (same identity gets the effect on the sibling path, asserted on a marker), CONTROL (an identity that must fail does fail), then PASS/FAIL. The owner's positive control runs during setup.
- IDOR/authz: curl replay via `docker exec bb-toolbox`, asserting on A's marker
- XSS: playwright-cli asserts a unique marker executed, not just reflected
- ATO: the full flow ends with the attacker session in the victim account, shown with the victim's marker
- business logic/race: before/after state read back from the API
- SSRF: an in-app reflection channel (webhook delivery log, preview, render output, error differential), or our own receiver (`tools/oob`) when the `oob` capability is valid; never third-party OOB services

## 7. Independent reproduction, then report

A fresh agent gets only `findings/<id>/` (steps, validator, which accounts to use) and reproduces without your notes. If it fails, the finding is not ready. Then `triage-validation` (reproducibility gate), `report-writing` and `evidence-hygiene`. Submission rules are in docs/operating-rules.md: user approval after independent reproduction; YWH Medium+ only.
