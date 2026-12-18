# Lessons

These notes come from a private bug bounty workflow that ran AI agents against public programs between mid
November and mid December 2026. Programs are anonymised (Program A to Program N). Only vulnerability classes
and aggregated numbers are given. No outcome here can be traced to a named program.

## Numbers

- 143 engagement directories were created. About 60 were touched and about 45 saw real authenticated testing.
- 27 finding records exist. By platform: 13 on one platform, 9 on another, 3 on a third, 2 on a fourth.
- Status of those 27: 9 killed, 6 independently reproduced and waiting, 3 duplicate, 2 informative, 2 not applicable,
  2 submitted, 1 draft, 1 validated, 1 triaged.
- 23 records are verified and 4 are false positives. All 4 false positives were found by the independent
  reproduction step, before submission.
- At the first retrospective, 17 findings were validated, 5 were killed before submission and 7 reports were filed.
  None was resolved at that point. Two were duplicates and two were closed as invalid.
- Nine of the 17 validated findings were stuck on platform or program state (submission limits, paused programs),
  not on quality.
- Bounties received by the time of writing: none.

## Where the time went

Counted across all engagements, the main causes of lost time were:

| cause | engagements |
|---|---|
| captcha or bot challenge that needs a person | about 19 |
| no usable account (phone, KYC, business e-mail screen) | about 16 |
| feature or role needs a paid tier | about 15 |
| WAF or IP block of the VPN exit | 9 |
| platform alias rejected or mail lost | 9 |
| app hosts missing from the listed scope | 7 |
| program paused or suspended | 4 |
| vendor-side breakage | 4 |

About 13 programs were parked at the gate in one day after fewer than 30 minutes and fewer than 100 requests each.
"Fifteen hunts without a finding" mostly meant fifteen targets that were never hunted.

## What found bugs

Of 17 validated findings, 13 followed one pattern: the same identity is denied on the primary path and allowed on a
sibling path. The variants were:

- a masked object whose settings or credentials sibling returns the secret
- a list endpoint that leaks what the detail endpoint denies
- an alternate verb that skips the check (PATCH against PUT)
- a generic or newer API that skips the check the dedicated API has
- action endpoints (regenerate, re-authenticate, delete) on an object the role cannot read
- a settings endpoint that lacks the admin check its neighbours have
- an advisory call that says "not allowed" while the enforcing call does it anyway
- a fine-grained deny that is ignored on a newly shipped resource type

Seven of ten SaaS findings sat in features shipped in the previous twelve months. Hits on programs that pay at all came
within about one hour and about 2,000 requests. Extra hours on a clean target added nothing.

By target type, multi-tenant B2B software with a free tier and at least three roles gave a validated finding on 7 of 21
targets. Open-source products with a hosted instance gave one on 2 of 3. Consumer apps gave 3 of about 10. Crypto
exchanges gave none in 6, and wildcard recon without accounts gave none in 7.

## State and lifecycle beat the replay matrix

About 570 single-request matrix cells across five programs produced no confirmed bug. On the same day the only three
confirmed bugs were state or lifecycle bugs: an object still usable after a flag should have disabled it, an object created by
one actor that a lower actor could cancel, and access that survived a state change of its object. Sibling replay is
also the first technique every other hunter runs, so its hits collide as duplicates.

The method was changed so that state tests start within the first hour and the matrix has a budget of about 45 minutes.

## Why hunters stopped empty

1. Targets were gated instead of hunted. Fix: a scoring step before activation, and scouts never hunt in the same brief.
2. A setup blocker with a legal workaround was treated as a reason to park. Fix: write the legal unblock path and its
   cost, send it once, park only if none exists. Never widen scope, bypass a bot check or pay.
3. The replay matrix used the whole session. Fix: matrix budget, state tests first.
4. The newest features were left in the "untested" list.
5. Leads were closed as "probably by design" without a quote. Fix: a lead closes only with a test result, a quoted
   documentation line, or an exact precondition.
6. "Next" items were written down and then dropped. Fix: open leads lead the next brief.
7. Brief wording turned continuation work into parking work. Fix: two brief types, NEW and CONTINUE.
8. A stop rule fired on the wrong signal. One WAF page ended a whole session. Fix: one WAF page ends that payload class
   only, with no variants or encodings. Any target 429, any IP block or any enforcer 403 or 429 still stops the session.
9. Primitives were logged but never chained. Seventy-three tagged primitives were used in zero chains.
10. What was submitted was the predictable class: duplicates and by-design behaviour.

## Safety incidents and near misses

- A shell function named like a core utility shadowed it and recursed. About 317 junk POST requests went to one
  identity provider endpoint in four minutes. The target answered 429 many times. The enforcer rate limit held the
  traffic at the configured rate and the stop rule ended the engagement. Rule added: never name shell functions after
  coreutils.
- Two further sessions stopped on their own 429 loops, as designed.
- Nine engagements had the VPN exit blocked. Two of those followed the agent's own XSS probes against a WAF-fronted
  site. Rule added: no XSS probing on a WAF front before the authorization work is done.
- An earlier lab run deleted another user's data through a GraphQL mutation that the shell-level denylist did not
  match. This is why the budget guard matches destructive operation names.
- No prompt injection incident was recorded. The defence for it is policy only (see docs/threat-model.md).

## Quality incidents

- Four of 27 records were by-design or false-positive claims that the independent reproduction killed.
- A real bug was closed twice as not reproducible. The report assumed the agent's environment: missing host, auth
  format and a required header, no mention of a role default the triager had to change, and a validator that only ran
  in the author's setup. The second submission pasted the first text unchanged. Rules added: steps start from an empty
  account in the UI, a resubmission fixes the stated reason first.
- One finding carried two different CVSS scores in two files. Rule added: one source of truth per finding, which is
  why the finding.yaml schema and linter exist.
- Duplicates came from obvious endpoints on old programs, not from novel paths.
- By-design closures: removed-member credentials that survive removal were closed as intended behaviour twice.

## What stayed hard

Everything behind captcha, bot protection, KYC or SMS was parked by policy. Classes that need out-of-band callbacks or
scanners were untestable under the rules. XSS, SSRF, race conditions and request smuggling produced no validated
finding. Cross-tenant IDOR with a tenant swap is hardened and heavily duplicated.
