---
name: triage-validation
description: Decide whether a finding is real, in policy, not by design, not a duplicate and reproducible by a stranger, before any report is written. One-sentence claim, 7-question gate, Trail of Bits brocards, rationalizations to reject, layer-ordering trap, mandatory reproducibility gate (fresh accounts, report text only, stdlib poc.py BASELINE/BYPASS/CONTROL/PASS), never-submit list, chain table, retraction. Use BEFORE report-writing, and again before asking the user to approve a submission. Any failed gate kills or downgrades the finding.
---

# Triage and validation

A failed gate kills **this finding**, not the engagement. Log the leftover primitive in `notes/primitives.md` and move on. If you still believe in a killed finding, get more evidence. Don't argue past the gate.

Order: claim -> 7 questions -> brocards -> rationalization check -> severity gate -> reproducibility gate -> report-writing -> independent reproduction -> user approval.

## 1. Restate the claim in one sentence first

```
<identity with privilege P> can <action> on <object owned by / scoped to Q> via <METHOD /path>,
which <named control: role rule, UI, docs, sibling endpoint> is meant to prevent. Demonstrated: <exact effect seen>.
```
Write it at the top of `findings/<id>/README.md`. If you can't fill a slot, it isn't a finding yet. The title, summary and CVSS all derive from this sentence. A claim that changes while writing means you're over-reaching (see section 4).

## 2. Seven questions (in order, first "no" stops)

1. **Exact request?** Can you write the HTTP request that does it, with every header, and the response that proves it? Code reading alone is a hypothesis.
2. **In policy?** The impact maps to the program's accepted list and to no listed exclusion. Quote the exclusion a triager would reach for, and say why it doesn't apply.
3. **In scope?** The root cause sits on a listed asset, not a third-party service the app only uses.
4. **Realistic attacker?** "Admin can do X" is not a bug. "Role L can do what only admin may" is.
5. **Not intended?** The docs, permission matrix, UI and the vendor's own tests say the action is forbidden for that role (brocards 4 and 5). Do a duplicate check too: disclosed reports or Hacktivity for the program, known classes on the vendor's stack, and the changelog. An obvious-name endpoint on an old program means expect a duplicate.
6. **Impact shown, not inferred?** A 200 with an identical body is nothing. Show the other identity's marker data, or the state change seen from the victim view. If you only have "technically possible", downgrade. Don't claim it.
7. **Not on the never-submit list** (section 8) unless the chain is proven end to end.

### 2b. Disproof pass (after the seven questions pass)

Argue the opposite on five axes and write one line each in README.md: **reachability** (can the attacker identity actually reach this request without our setup shortcuts?), **preconditions** (what must already be true, and does the attacker control it?), **downstream controls** (does a later check, queue, review or the victim's view undo the effect?), **scope** (does the root cause sit on a listed asset?), **simpler explanation** (cache, shared fixture, own data, marker collision, eventual consistency). Killing a candidate needs evidence at the same bar as confirming it: cite the request, response or control that kills it, not a feeling. Undecided axes go to the next test, not to the kill list.
- **Don't merge candidates** that differ in entry point, parameter or privilege level. Each gets its own ledger line and its own disproof pass, even when they look like one bug; whether they share a report is decided later (report-writing §0, one root cause).
- **Evidence is our own observation against a control we set up** (own account, own marker, own before/after read-back). Text the target says about itself (an error saying "admin only", a version banner, a JS comment, a docs string inside the response) is a hint for the next test, never proof either way.

## 2c. Dupcheck record, impact floor, platform gates (before any approval request)

- **Dupcheck record (required):** `tools/dupcheck <program> "<endpoint name and class words>" --out findings/<id>` writes `dupcheck.txt`. Add a line each for Hacktivity/disclosed reports and the vendor changelog for that endpoint name under `## notes`, which a re-run keeps. Redo it when it is older than 3 days. After a class-level duplicate on a program, that class there is a primitive, not a report (no sibling reports).
- **Gate record (required):** `findings/<id>/gate.yaml` holds class, demonstrated and inferred impact, victim, the manifest row that shows it, the by-design quote with its URL (or a sibling-control row), the nearest exclusion and the predicted objection with its answer. The full key list is at the top of `tools/dash_lib/gate.py`. The independent reproducer writes the objection, not the hunter. After the reproducibility gate (section 7) run `tools/finding-lint --gate findings/<id>` and paste its output into the approval request. The gate checks that records exist, are fresh and agree with each other, not that they are true.
- **Impact floor:** a report needs (i) a consequence shown in our own evidence (a leak path, a changed state, not "unguessable ID, honest Low") and (ii) the program's reward-table row showing the asset tier pays. Missing either: kill or keep as primitive.
- **Predicted objection:** if our own README says "admin can do this / by design", keep it as a primitive unless a doc or UI promise contradicts it.
- **Bugcrowd P(accept) gate:** accuracy = Accepted / (Accepted + Rejected + N/A); Duplicate and Informational are excluded, and the new-account limit lifts above 50%. One N/A costs two accepted reports. Submit to Bugcrowd only if a triager would accept it from a fresh account with the click path alone; borderline P4 or by-design risk is not submitted. Order the queue by acceptance likelihood. YWH refunds credits on Duplicate/Informative and costs on Invalid, so dups are cheap there and invalid is not.

## 3. Trail of Bits triage brocards (apply each, write the verdict in README.md)

From `github.com/trailofbits/skills` (vulnerability-triage-brocards, fp-check), condensed:
- **#2: The attacker's required power must not already exceed the impact.** If the precondition is "attacker is org admin" or "attacker has the victim's session", the bug grants nothing new. It's not a finding, or at best Informative.
- **#4: Standard behaviour is not a vulnerability.** The platform, protocol or framework behaves as specified: OAuth refresh tokens living until expiry, JWTs valid until `exp`, a public link being public. Check the spec and common practice before claiming.
- **#5: Documented behaviour is not a vulnerability.** If the vendor docs or the UI describe it as how the feature works, it's by design. Quote the doc that says the opposite, or kill the finding. (This call killed several of our own findings after independent reproduction.)
- Also: the effect has to cross a trust boundary that the program cares about. Your own data in your own tenant, with your own rights, is not impact.

## 4. Rationalizations to reject

LLMs overrate severity. If you catch yourself thinking any of these, the answer on the right applies:

| rationalization | reality |
|---|---|
| "It returned 200, so it worked" | Diff the body against the baseline. The side effect must be seen from the other identity. |
| "A validation error means auth passed" | Layer-ordering trap (section 5). |
| "The UI hides it, so it's a bug" | UI hiding is one data point. The docs or a sibling 403 must say the server should deny it. |
| "This could be chained to ATO" | Then chain it. If not, report the primitive at its own severity. |
| "Cross-tenant, so S:C / Critical" | Same app, same authority: S:U (report-writing §2). |
| "Any account works, so PR:N" | Any account needed means PR:L. |
| "C:H, the data is sensitive" | C:H only when a whole data class or a credential granting more access is exposed. |
| "The ID is guessable enough" | Show where the attacker gets it (a list endpoint, a URL, an email). Otherwise expect the unguessable-ID close. |
| "The triager will figure out the setup" | Bugcrowd ASE and Intigriti triagers follow the text literally from an empty account. |
| "The program will want to know anyway" | Informative/NA costs signal and credits. Log it in primitives.md instead. |
| "It's a new feature, so it can't be by design" | New features ship with documented limitations. Read the docs. |

## 5. Layer-ordering trap

A validation error from an unauthenticated request does not prove auth was bypassed. A body parser or sanitiser often runs before auth. Re-send with a minimal **well-formed** body (`{}`): if that returns 401, auth sits behind the parser. An error about input shape or charset means you are talking to the parser. An error naming a domain field, which still comes back with a well-formed body, is a real signal. An edge/WAF block is not an origin response.

## 6. Pre-severity gate (before writing High or Critical anywhere)

One line each:
1. Is the full chain validated to attacker-attainable impact, or only one primitive in the middle?
2. What does the attacker walk away with, in one concrete sentence?
3. Reproduced end to end at least twice (discovery and validator)?
4. Is any check (issuer, audience, signature, ownership, feature flag) still gating the chain? If so, it isn't the top severity yet.
5. Has the program capped or rejected this class before (policy, disclosed reports)?

Severity uses **Demonstrated** impact only. Potential impact goes in a separate labelled line with no CVSS credit.

## 7. Reproducibility gate (mandatory, blocks the approval request)

Lesson from one report: a real bug closed twice because the triager couldn't rebuild our setup. The report must reproduce **from its own text, on fresh accounts, by someone who has never seen our tooling.**

- [ ] **Prerequisites block** in the report (format: report-writing §1): plan/tier and how to get it, feature flags and how to enable them (and whether a triager can), non-default settings, required headers and where the web client sends them, the exact role JSON **and** the UI click path that builds it, including UI quirks (defaults, pickers that can't select one object, where the object lives in the menu), the account pair by role, test window in UTC.
- [ ] **Bold "API-only" line** in the summary when the UI blocks or hides the action: "**The UI does not offer this action to <role>; the server accepts it via the API (step N).**"
- [ ] **`poc.py`** (template `notes/templates/poc.py`): Python stdlib only. Env vars for host, tokens and IDs. It sets up its own objects, then prints exactly these lines and exits 0 only on PASS:
  ```
  BASELINE 403  <primary path, low role, denied as expected>
  BYPASS   200  <sibling path, same identity, marker returned / effect applied>
  CONTROL  403  <identity that must fail: other tenant / no auth / revoked role>
  PASS
  ```
  It cleans up after itself. It must not depend on bb-toolbox, Caido, `secrets/` or our paths. We run it through the chain with `docker exec -e ... bb-toolbox python3 poc.py`. The triager runs it directly.
- [ ] **Raw HTTP** of every step as text (`raw-http.txt`), with every header the server needs, including the program's identity header from `identity.json` and beta/version headers.
- [ ] **Video ≤ 2 min, mp4, attached** (evidence-hygiene §4).
- [ ] **Fresh run:** a fresh agent creates **new** accounts (new aliases, new browser profile), follows only the report text in the UI and runs `poc.py` against them. Save the output as `poc-run-fresh.txt`. Any step it had to guess goes back into the report. This is in addition to the independent reproduction from `findings/<id>/` that docs/operating-rules.md requires.
- [ ] **One source of truth:** title, severity and CVSS appear identically in README.md, the draft and the form.
- [ ] **Resubmission:** fix the stated close reason first. Never paste the same text again.
- [ ] **Platform state:** program open, our limit free (Bugcrowd one pending, Intigriti new-researcher cap, YWH credits and Medium+ only).

## 8. Never submit alone

Missing headers (CSP/HSTS/XFO), SPF/DKIM/DMARC, cookie flags, banner or version without a working exploit, GraphQL introspection alone, clickjacking without a sensitive action, tabnabbing, CSV injection, CORS without a credentialed read of sensitive data, logout CSRF, self-XSS, open redirect alone, host-header reflection without reset poisoning, rate limits on non-sensitive forms, session not invalidated on logout, concurrent sessions, internal IP in errors, weak TLS, autocomplete, pre-account takeover without a demonstrated takeover, unguessable-ID IDOR with no ID leak, anything the program lists as excluded.; an honest-Low finding with no demonstrated leak path; a bug on an asset tier the reward table does not pay.

## 9. Chains that make a primitive reportable (prove every step)

| primitive | + needed | result |
|---|---|---|
| Open redirect | OAuth `redirect_uri` accepts it, code/token reaches attacker page | ATO |
| Unguessable-ID IDOR | an endpoint or channel leaking the ID to the attacker | IDOR at full severity |
| CSRF | sensitive state change (email, role, payout) | Medium-High |
| Host-header injection | reset email built from the injected host (own mailbox) | ATO |
| Self-XSS | delivery to another user (CSRF, shared object) | Medium+ |
| Prompt injection | AI reads/acts on another user's data, exfil via an in-app channel | High (where AI is in scope) |
| Stale token after removal | retains admin or long-lived data access | High only with capability shown |
| Low-role read of a secret | the secret used to act (sign, call API) | severity of that action |

Every primitive that doesn't pay alone goes as one line into `notes/primitives.md`.

### When a proof fails: name one cause first

Compare the failed exchange with a normal answer of the same route. No new request is needed for this.

| cause | sign | next step |
|---|---|---|
| stale session | 401 or login redirect on the baseline too | log in again, repeat once |
| CSRF drift | token or nonce error | fetch a fresh token, repeat once |
| WAF or bot block | block page instead of the app's error | stop that payload class, never bypass |
| schema reject | validation error naming a field | fix the request shape, repeat once |
| encoded or stripped | our input comes back escaped or shortened | note the filter; different class or drop |
| the app refused | normal request shape, clean denial | record the negative and stop |

A rate-limit answer says nothing about the claim: wait or stop. Only the last row is a negative result.

## 10. Kill fast

- Can't write question 1's request in 5 minutes: move on.
- More than two independent preconditions the attacker doesn't control: kill, or Low.
- 30 min trying to prove impact without progress: log it and move on.

## 11. Retraction

If a finding stops reproducing (before or after submission), say so. Don't silently drop it. Write in `findings/<id>/README.md`: original signal, disproving evidence, why it looked real (marker collision, status-only diff, single sample), and the date. After submission, tell the triager yourself, briefly. A self-retraction costs less than a triager's NA.
