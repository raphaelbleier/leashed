---
name: report-writing
description: Write the bug bounty report after triage-validation has passed - first-screen rules, title formula, mandatory prerequisites/environment block, CVSS argumentation one line per metric (PR:L, S:U for same-app cross-tenant, Demonstrated vs Potential, program impact table or VRT quoted), "Why this is not intended" paragraph with doc/source quotes, AI-disclosure rule, facts sheet for programs that ban AI-written text, per-platform templates in notes/templates/, dispute handling. Use after triage-validation and before asking the user to approve a submission.
---

# Report writing

Templates: `notes/templates/report-{h1,bugcrowd,ywh,intigriti}.md` and `notes/templates/poc.py`. Copy one into `findings/<id>/report.md`, fill it in, and delete every placeholder and HTML comment.
Gate first: `triage-validation` (including the reproducibility gate). Evidence: `evidence-hygiene`.

## 0. Rules for every platform

- **First screen:** title, one sentence on the bug, one sentence on the demonstrated impact, the severity proposal. Summary ≤ 120 words. The steps start right after it. Long background and source dives go to the bottom or get cut.
- **Title** (≤ 110 chars, demonstrated impact only): `<Role> can <verb> <asset> via <endpoint> despite <control>`. Example: "Viewer role can delete projects via /api/v1/projects/{id} despite a read-only role".
- **Never** write "could potentially", "may allow" or "might". Either it was shown, or it goes under "Potential (not exercised)".
- **One root cause per report.** Siblings with the same missing check and the same fix go in one report. Different checks or different fixes get separate reports (anything a triager might mark partly duplicate).
- **Every curl is copy-paste complete:** variables at the top (`HOST`, `L_TOKEN`, `OBJ_ID`), auth format, beta/version headers, the program identity header from `engagements/<slug>/identity.json`. Show the expected status and the key response line under each request. Run the block literally through the chain before submitting.
- **Two reproduction paths** when the bug is reachable in the UI: a click path (plus video) and the API. Bugcrowd and Intigriti triagers start in the UI.
- **Marker values** (`BBMARKER-<id>-<rand>`) instead of real secrets. Accounts by alias and role.
- Translate UI labels in foreign languages and give the English label in brackets.
- **Triager click-path pack:** UI-only path from an empty account with the default roles stated (a role that defaults to `no_access` kills the report), exact header names and version values (e.g. `X-Api-Version: beta`), a mp4 under 2 min, `poc.py` as the second path. For state-heavy bugs ask the program through a platform comment, never in the report, whether it can supply test accounts.
- **Resubmission rule:** fix the stated closure reason first; never paste the same text again, never a new report for the same bug. Bugcrowd "Request a Response" (limit 2 per report) only with new evidence.
- **Time to submit:** pre-draft this report while validating; L3 to filed under 4 h on HOT programs (`hunt-high` §5). The approval request goes out with `findings/<id>/dupcheck.txt` attached.
- Plain, short, first person, no textbook explanation of the bug class, no speculation about other customers' data.

## 1. Prerequisites / environment block (mandatory, right after the summary)

~~~markdown
## Prerequisites (from an empty account, ~N min)
- Plan/tier: <Free | 14-day trial of X, started at <URL>>. Nothing paid.
- Feature flags / non-default settings: <none | name, where it is enabled, whether a triager tenant can enable it>.
- Accounts: A = <role> (owner of the tenant), L = <role>, B = owner of a second tenant (control). Emails per program rule (<alias pattern>).
- Role setup, UI: <Menu > Submenu > Button>, then <exact labels>. Quirks: <e.g. "roles built in the UI start with no permissions; add read access first", "the picker can't select a single object; use the JSON editor">.
- Role setup, exact JSON (paste into <where>):
  ```json
  { ... }
  ```
- Object: as A, create <object> at <Menu > Path> named `BBMARKER-...`. It lives under <Menu > Path> in the UI.
- Tokens: <where to copy them, format: "Authorization: Bearer ..." / cookie name>; lifetime <N min>.
- Headers: `<Header: value>` (sent by the web client itself, see <bundle file / request>), `<program identity header>`.
- Tested: <YYYY-MM-DD HH:MM–HH:MM UTC>, region <x>, egress IP <ip>.
~~~
If the UI blocks or hides the action, the summary carries in bold: **"The UI does not offer this action to <role>; the server accepts it via the API (step N)."**

## 2. Severity argumentation block

```markdown
## Severity
Proposed: <Medium> — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N (6.5)
- AV:N — reachable over the internet at <host>.
- AC:L — no race and no victim-side setting; <header X> is sent by the official web client; <feature> is on by default for <tier>.
- PR:L — attacker needs a <role> seat in the tenant (lowest paid / free role).
- UI:N — no victim action.
- S:U — the impact stays inside <app>'s own authorization authority.
- C:H — full <secret / data class> returned (step 2, marker visible). / C:N
- I:N — / I:H — <modify/delete/role change shown in step N>.
- A:N.
Program table: "<quoted row from the program's severity table>" / Bugcrowd VRT: `<Category > Subcategory > Variant>` (baseline P<n>).
Demonstrated: <what step N proves>.
Measured: <N> of <M> variants gave the effect (<what varied: objects, roles, endpoints>); control: <K> of <K> blocked (<which identities>).
Proof basis: <executed live (L4: validator + independent reproduction) | executed live, own validator only (L3) | static / not executed (L2: not reportable)>.
Potential (not exercised, no CVSS credit): <one line, or "none claimed">.
Not higher because: <e.g. needs a seat in the victim tenant; no cross-tenant path>.
```
The Measured line counts every variant tried, including the ones that did not work; a denominator a triager can re-run is harder to dispute than "it works". Proof basis maps to the hunt-high proof levels; below L3 there is no report.

Scoring rules:
- **PR:** PR:L whenever any account is needed. PR:N only with no account at all. PR:H when it takes an admin-level role.
- **S:** S:U for same-app cross-tenant and cross-role (published advisories score it that way). S:C only when the vulnerable component and the impacted one sit under different authorities, e.g. stored XSS in the app hitting the browser, or SSRF reaching cloud credentials. Claiming S:C for a tenant break invites a downgrade of the whole report.
- **C/I:** C:H for a whole data class or a credential that grants further access; C:L for partial or low-value data. I:H for modify/delete of others' objects or role/permission changes; I:L for limited fields.
- **AC/AT:** a non-default victim-side condition outside the attacker's control means AC:H (3.1) or AT:P (4.0). Say so; don't hide it in the steps.
- Use the CVSS version the program uses. Quote its severity table or VRT row exactly. Bugcrowd "Privilege Escalation" has no fixed priority, so name the admin-only actions reached. YWH benchmarks your vector against accepted reports on the program: cite disclosed same-class reports if there are any.
- **Bugcrowd and YWH form severity are set separately from the body. Keep all three (README.md, draft, form) identical.**

## 3. "Why this is not intended" paragraph (mandatory)

```markdown
## Why this is not intended
- Documented permission: "<exact quote>" (<docs URL>, retrieved <date>).
- The check exists and works on the sibling: `<METHOD /sibling>` returns 403 for the same identity (step 1).
- The UI hides or denies <action> for <role> (screenshot NN).
- Source (open source only): `<file>:<line>` at commit <sha> (permalink) applies `<check>`; `<handler>` lacks it.
- Exclusion "<quoted exclusion>" does not apply: <one line why>.
```
Quote; don't paraphrase. With no doc, sibling or UI evidence, the finding fails brocard 5 and goes back to triage.

## 4. AI disclosure and AI-text bans

Read the program rule from `engagements/<slug>/work/policy.md` before drafting.
- **Program mandates disclosure:** add exactly one line at the end of the report: "Tested with AI-assisted tooling; every step was verified manually." Nothing more.
- **No mandate:** no mention at all. Reports go out under the researcher's name; no AI attribution anywhere (docs/operating-rules.md).
- **Program bans AI-written text** (for example a program that states "low-effort or AI-generated content ... will be rejected"): don't draft prose. Deliver `findings/<id>/FACTS.md` plus the evidence pack, and the user writes the report. FACTS.md holds data only: the claim sentence, the prerequisites block, numbered steps as request/expected-response pairs, CVSS metric list with evidence pointers, the quotes for "not intended", controls, test window, attachment list. Use no full sentences of report prose.
- Every platform requires human validation of AI-assisted findings. The user's approval step covers that, so never skip it.

## 5. Attachments (every report)

`poc.py`, `poc-run-fresh.txt` (fresh-account run), `raw-http.txt`, `NN-<what>.mp4` (≤ 2 min), `NN-<what>.png`. Redacted per `evidence-hygiene`. No external links (Drive, YouTube, Loom).

## 6. Fix section

2–3 lines: the missing check, where its sibling already has it, and that the same check belongs on <list of sibling endpoints>.

## 7. After submission

- Record the report ID, URL and state in `findings/<id>/SUBMITTED.md` and `notes/report-status.md`.
- Answer triagers within a day, short and factual, with new evidence rather than repetition. Don't ping.
- **Disputes:**
  - **Bugcrowd:** one "Request a response" on the closed report ("Issue is reproducible" / "Priority"), carrying the new material that fixes the stated reason. Each NR/NA counts against researcher metrics, so never open a new report on the same bug.
  - **HackerOne:** add reasoning in a comment; request mediation only after about 2 weeks without progress.
  - **Intigriti:** a formal appeal with new evidence.
  - **YWH:** argue the vector metric by metric.
- **Retest after "Resolved":** rerun `findings/<id>/` validator and the `hunt-high` §3b sibling sweep on the fixed endpoint (a fix bypass is a new report on most programs; check the policy). Verdict in `findings/<id>/retest.md`: **reproduced** (the original effect seen again, with evidence), **fixed** (same accounts and preconditions, the bypass now fails AND the positive control still works), or **inconclusive** (session expired, feature gone, block page: say what is missing). One failed request is never "fixed".
- Draft any dispute text for the user and send nothing without approval. (The no-check-in rule covers testing, not platform messages.)
