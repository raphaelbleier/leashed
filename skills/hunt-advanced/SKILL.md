---
name: hunt-advanced
description: Advanced High/Critical tactics for classes other hunters skip because they need state, setup or a second parser - multi-step workflow and billing/plan state machines, second-order (stored-reference) authz, event streams (webhook/websocket/notification/email payloads) and deferred jobs that re-use stale permissions, cross-feature confused deputies (import/export/clone/template/move/share), tenant/context switching (active-org, per-org SSO/MFA enforcement), identity and identifier normalisation (email case/unicode/encoded-word, slugs), front/back parser differentials (JSON duplicate keys, type and content-type switching, path normalisation between gateway and app), ORM filter leaks, flag-gated and unreleased features, client-side trust (OAuth popup postMessage, CSPT2CSRF, cookie tossing from own tenant subdomain), cache deception where allowed, client-signed or client-encrypted requests (re-signing), server-side template and HTML-to-PDF rendering sinks, cross-site WebSocket/SSE hijacking and channel authz, NoSQL operator injection, CRLF header injection, session puzzling. Use when the hunt-high authz matrix and sibling sweep came back clean, when a program is old or dup-heavy, when a target has multi-step flows, plans/trials, imports/exports, templates, webhooks, several orgs per user, tenant subdomains or a filterable list API, and before giving up on a target at the 90-min stop rule.
---

# Hunt advanced (where the duplicates are not)

In our own testing most validated findings were sibling-path authz, and the outcomes were mostly duplicates and informatives (a heavily tested program, a duplicate filed the same day, a by-design closure). Sibling-path authz is what everyone with Autorize finds first. This skill covers classes that need **state, setup or a second parser**. Those are the bugs other hunters leave behind because one replay per request cannot see them.

Use it **alongside** `hunt-high`: start one tactic within the first 60 min of authenticated time (`hunt-high` §3c), not after the matrix is exhausted. On a program older than ~2 years, start with it. In one session every validated lead came from state (a feature flag, a conversion flow), and the replay matrices found nothing. Not duplicated here: role/sibling sweeps (`hunt-high`, `hunt-idor`), SSO/SCIM/invite/email-claim trust (`hunt-identity-tenancy`), app/webhook-outbound/SDK trust (`hunt-integrations`), races (`hunt-race-condition`, enforcer 1 rps), CORS/postMessage basics (`hunt-cors`), chaining (`hunt-chains`).

## Rules fit (read first)

- Every tactic below works at **1 rps with single requests**. Nothing here needs a scanner, brute force, OOB callbacks or a race burst. Where a tactic needs many requests (ORM leak), prove it on a few characters of our own marker and stop.
- **Parser differentials target the app's own authz/routing layer, never a WAF or bot protection.** If the differential that "works" is the WAF letting a payload through, that is WAF bypass: stop.
- Cache tactics only when `work/policy.md` says cache poisoning/deception is in scope; deception only on unique cache-buster paths for our own victim account B, never on shared pages.
- Own accounts and data only. "Victim" is always our account B or tenant T2.
- Host header stays in scope (enforcer). Path, header and body tricks are fine.

## Working method for every tactic

1. **Model the state first.** For the feature, write the state machine into `work/state-<feature>.md`: states, transitions, which request does which transition, which check guards it (`hunt-high` L2: where the guard lives). Build it from Caido history (`caido_list_requests` filtered on the feature) and the JS (`tools/jswatch <slug>` report: routes, GraphQL ops, flags).
2. **Find the transition nobody checks:** skipped step, reordered step, replayed step, step run in another context (other org, other plan, after demotion), step run by a deferred worker.
3. **Prove it with a before/after read-back** from the API (not a 200), plus a negative control that must fail.
4. Primitive that doesn't pay alone -> `notes/primitives.md` with `{gives: ...; needs: ...}` (`hunt-chains`).

Ledger tags for `work/hypotheses.md`: `ADV-T<n>` so `tools/gadget-index` and later sessions can see which tactic produced a line.

---

## T1. Multi-step workflow desync (step skip, reorder, replay, cross-object)

- **What:** flows with ≥2 requests (checkout, approval, onboarding, verification, publish, transfer ownership, delete-with-confirm, export-then-download, invite-then-accept, conversion of a shared object into a personal one). The server validates at step N but trusts state from step N-1 that the client can still change.
- **Why missed:** replay tools test one request at a time. The bug is in the *sequence*: step 3 with the object ID of another run's step 1, or step 2 after step 1 was cancelled.
- **Test:**
  1. Record the full flow as A in playwright-cli (Caido records). Number the requests. Note the IDs/tokens each step returns and which later step consumes them.
  2. For each consumed value, test: (a) **skip**: call step N without N-1 (fresh session); (b) **swap**: run two flows in parallel *sequentially* (flow X and flow Y up to the last step), then finish X with Y's token/ID; Y can belong to B or to a cheaper/other-plan object; (c) **mutate after validate**: change the object (price, recipient, role, target org, file) between the validating step and the committing step; (d) **replay the commit** after cancel, after expiry, after the object changed owner; (e) **back-transition**: move an object from a final state back (`published -> draft`, `approved -> pending`) and edit it there, then forward again: is approval re-required?
  3. Approval workflows: approver approves version 1, requester edits, does the approval carry over?
  4. **Session puzzling:** a session variable set by flow X is read by flow Y as if authenticated. Example: password-reset step 1 (or registration step 1) stores `user_id`/`email` in the server session for our own account B; then, in the same session, call a page or API of flow Y (profile, MFA setup, email change) that reads that variable. Hit = Y acts as B without B's login. One request per Y candidate.
- **Proof bar:** read-back shows the committed state that the documented flow forbids (e.g. approved change with content the approver never saw; transfer completed to an unvalidated target). Negative control: the same commit with a fresh, un-swapped token is rejected or gives the expected state.
- **Sources:** Kettle, Smashing the state machine (sub-states, "everything is multi-step") https://portswigger.net/research/smashing-the-state-machine ; PortSwigger business-logic flaws (workflow validation) https://portswigger.net/web-security/logic-flaws/examples

## T2. Billing, plan and trial state machines

- **What:** entitlements derived from a plan field that changes over time: trial start/expiry, downgrade, seat count, cancelled-but-active period, plan stored in JWT/session/org cache vs checked live, a "dev"/internal plan reachable by ID.
- **Why missed:** needs waiting, several workspaces and boring bookkeeping. Most hunters test "call the paid API from free" (`hunt-high` §1d) and stop.
- **Test (free/trial only, never pay):**
  1. Write the plan ledger: plan IDs from the pricing/checkout JS and API (`plan_id`, `tier`, `sku`, `price_id`), entitlements per plan, where the server reads them (JWT claim? org object? per-request lookup?).
  2. **Trial re-entry:** create a second workspace/org under the same user, start a trial there; does the entitlement attach to the user and carry into the first workspace? Change plan to an unlisted plan ID (from the JS) via the plan-change API.
  3. **Expiry:** keep a session/token minted during the trial. After the trial ends (or trial-cancel where offered), do paid APIs still work with the old token, and with a fresh one? Do objects created in trial (SSO config, extra seats, audit export schedules, API keys with paid scopes) keep working?
  4. **Seat/limit transitions:** fill the seat limit, downgrade/end trial, then accept a pending invite created before. Limits checked at invite time only?
  5. **Plan field writes:** mass-assign `plan`, `trial_ends_at`, `features`, `seats` on org PATCH (`hunt-identity-tenancy` §2.6 covers the field list; here do it *during* a transition, e.g. in the checkout/plan-change body).
- **Proof bar:** a paid capability used after the state machine should have removed it, shown with one call and read-back, plus the control (a never-trial org gets 402/403 on the same call). Programs often rate "free paid feature" Low/Medium unless it is security-relevant (SSO enforcement off, audit log, seat limit with money) or clearly monetary; check the reward grid first.
- **Sources:** Hamada, plan switch to unlisted dev plan -> repeat trial https://medium.com/@hossam_hamada/subscription-bypass-leading-to-full-access-to-paid-features-7c3a1bf6487c ; sharp488, UI-removed trial API still live https://medium.com/@sharp488/payment-bypass-via-api-request-to-activate-premium-plan-on-private-bug-bounty-program-bbd7fc91ef99

## T3. Second-order authz (stored references)

- **What:** we cannot read object X directly, but we can **store X's ID** in one of our own objects (saved filter, report/dashboard widget source, default template, avatar/file ID, linked record, parent ID, notification target, export scope, automation rule, AI context). A later renderer, job, mail or export dereferences it with service privileges.
- **Why missed:** the write returns 200 (we wrote our own object), the read of X returns 403, and nobody looks at the third request where the deref happens.
- **Test:**
  1. From the GET responses of our own objects, list every field that holds a foreign-key ID (`*_id`, `*_ids`, `source`, `filter.*`, `scope`, `default_*`). `tools/proxylog2openapi` + the bodies in Caido history give the list.
  2. Set each to B's object ID (B's ID from B's own session). The write may succeed or fail; both are information.
  3. Trigger every consumer: render the dashboard/report, run the export, send the digest/notification (to our own mailbox: `tools/mail-latest`), duplicate the object, open it in the mobile API, print/PDF it, ask the AI assistant about it (only where AI is in scope).
  4. Search the consumer output for `B-PRIV`.
- **Proof bar:** `B-PRIV` (marker inside B's object) appears in A's output. Control: the same field set to a nonexistent ID gives an error/empty, and the direct read of B's object as A is 403/404.
- **Sources:** Intigriti, advanced IDOR guide, second-order section (scheduled export re-reads the stored user ID) https://www.intigriti.com/blog/news/idor-a-complete-guide-to-exploiting-advanced-idor-vulnerabilities ; Kettle on hidden second-order attack surface, "Cracking the lens" https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface

## T4. Event streams and deferred execution

- **What (a) event payloads:** webhooks, websocket/SSE events, in-app notifications, digest e-mails, activity feeds and audit logs often serialize the **whole object** for every subscriber, without the per-user filter the REST read applies. **(b) deferred execution:** scheduled posts, recurring exports, automations, rules, saved reports, and integrations created while the creator had permission keep executing after demotion/removal, with the creator's *old* rights checked at create time only.
- **Why missed:** REST authz gets tested; nobody diffs the event payload against what the same subscriber may read. Deferred bugs need a wait and a role change.
- **Test:**
  1. (a) Subscribe as the low role (webhook on a receiver we control? only an in-scope "webhook test/last delivery" view counts as a channel; no external catchers; otherwise use websocket/SSE via `caido_ws_connect`/`caido_ws_read`, notifications, our own mailbox). As A-admin, change a private object L cannot read. Diff the event payload against L's REST read of the same object (`caido_diff_responses`). Fields L's REST call hides but the event shows = finding candidate (a websocket event that broadcasts attributes the REST read hides is this shape).
  2. Check event *selection*: does L get events for objects in channels/projects L is not in? Does a removed member's open websocket keep receiving?
  3. (b) As L, create every deferred thing allowed now (scheduled post with file, recurring export, rule, automation). Demote/remove L. Wait for the next run. Does it run with L's old rights, and does output land where L can still read it?
  4. **Cross-site WebSocket / SSE hijacking:** if the WS handshake (or an `EventSource` with credentials) authenticates by cookie only, open it from a page on a different origin in our own browser (a local HTML file or a playwright-routed fake origin). If our victim account B's session streams B's data to that page, it is a cross-site read. Check the server's `Origin` check and the session cookie's `SameSite` value; they decide whether the finding is real.
     Also compare transports (precondition: WebSocket or `graphql-ws`): run one operation the low role is denied over HTTP through the socket, and from a foreign origin send one mutation on our own object. Proof: read-back shows the change; control: a refused origin, or both transports deny. With `SameSite=Lax` or `Strict` cookies the cross-site variant is not reportable. Stop at one operation. Not lab-tested. Source: Include Security, cross-site WebSocket hijacking in 2025 https://blog.includesecurity.com/2025/04/cross-site-websocket-hijacking-exploitation-in-2025/
  5. **Channel authz:** as A, subscribe to B's channel/room/topic id (taken from B's own traffic) and send frames that reference B's objects (`caido_ws_send`). Frame type confusion: `id` as array or object, `__proto__` keys (as in T8).
  6. Each frame is one action. Never flood a socket, never send oversized frames.
- **Proof bar:** (a) payload contains `A-PRIV` fields L's REST read omits, captured from L's own channel; control: same event for an object L can read matches the REST shape. (b) After demotion, the job produced an effect only the old role could cause, read back via API; control: the same job created after demotion is rejected.
- **Sources:** Kettle, state machine/sub-states (re-check at execution) https://portswigger.net/research/smashing-the-state-machine ; Intigriti second-order IDOR (scheduled job re-reads stored identity) https://www.intigriti.com/blog/news/idor-a-complete-guide-to-exploiting-advanced-idor-vulnerabilities

## T5. Cross-feature confused deputies (import, export, clone, template, move, share)

- **What:** features that copy or move data between containers: import file with embedded IDs, project/board export-then-import, "duplicate", "use as template", "copy to workspace", "move to project", public template galleries, share links that later get re-scoped, "save as" from a shared view.
- **Why missed:** each half is checked against one container. The deputy checks the **source** (we can read our own export) and not the **destination**, or the reverse; IDs inside an import file are trusted as-is.
- **Test:**
  1. Export our own object, edit the file: replace internal IDs (`parent_id`, `owner_id`, attachment/file keys, linked record IDs, `org_id`) with B's, re-import as A. Does the import attach B's children, files or comments to A's copy? (an import that trusts a storage key taken from the file is this shape.)
  2. Clone/duplicate/template: clone A's object whose children point to B's objects (via T3), or clone a template B published as "private". Do children copy with B's content?
  3. Move/copy between our own two orgs T1->T2 and between projects where we have different roles: is the role at the destination checked? Is the role at the source checked (move B-visible-only object out to where we are admin)?
  4. Share link lifecycle: create link, restrict the object (private, delete, change permission), does the link still serve; can the share-link viewer reach siblings (comments, attachments, version history) through the share token?
- **Proof bar:** after the import/clone/move, A reads `B-PRIV` (or writes into B's container) through A's own copy; control: direct read of B's object is 403, and the same import with A's own IDs behaves normally.
- **Sources:** Doyensec/GitLab parser and import-path chains ("Devfile adventures", import tarball to file write) https://blog.doyensec.com/2025/03/18/exploitable-gitlab.html ; GitLab import service file write (HackerOne #298873) https://gitlab.com/gitlab-org/gitlab-foss/-/work_items/41210

## T6. Tenant and context switching

- **What:** a user in several orgs. The **active org** is held in server session, a cookie, a JWT claim or a header. Checks done at login (SSO-required, MFA-required, IP allowlist, session length) or at switch time get bypassed by logging in through an org without those rules and switching. Permissions cached at switch go stale after removal.
- **Why missed:** needs 2+ orgs per user with different policies; most hunters have one org per account.
- **Test:**
  1. Setup: user U member of T1 (no SSO/MFA/IP rule) and T2 (with whatever enforcement the free/trial tier allows: MFA-required, SSO-required, IP allowlist, session timeout). Use our own IdP (`notes/idp-kit.md`) where SSO is needed.
  2. Log in via T1, switch to T2: is T2's enforcement applied? Then call T2 APIs with T1's token + T2's ID in path/header (`hunt-identity-tenancy` §2.7 covers header routing; here the focus is **enforcement and cached context**).
  3. Remove U from T2 while U's session has T2 active. Do requests without an org parameter still hit T2 (session default)? Do mobile/API tokens with an `org` claim still work?
  4. Two tabs: tab 1 on T1, tab 2 switches to T2; does a form submitted in tab 1 write into T2 (CSRF-token or org taken from session)?
  5. Per-org MFA bound to the user instead of the org: does a factor satisfied in one org count for another org's MFA requirement?
- **Proof bar:** an action in T2 succeeds although T2's enforcement should have blocked U's session (read-back + audit log entry), or after U's removal. Control: a direct login into T2 is challenged/blocked.
- **Sources:** Doyensec, multi-SSO Cognito user pools (cross-IdP context confusion) https://blog.doyensec.com/2026/05/05/cloudsectidbits-masso-cognito-sso.html ; Mollema, Entra actor tokens, token tenant not checked (CVE-2025-55241) https://dirkjanm.io/obtaining-global-admin-in-every-entra-id-tenant-with-actor-tokens/

## T7. Identity and identifier normalisation

- **What:** the app normalises an identifier for **lookup/uniqueness** but uses the raw one for **delivery or authz** (or the reverse). Email: case, Unicode case-mapping collisions (dotless `ı`, `ß`->`SS`, fullwidth, ligatures), NFKC compatibility forms, trailing dot in domain, IDN/punycode, `+tag`, Gmail dots, RFC 2047 encoded-words and quoted local parts (Heyes). Slugs, org names, usernames, custom domains: fullwidth/confusable collisions, truncation at length limits.
- **Why missed:** needs knowledge of which layer normalises and patience with mailboxes; scanners don't do identity.
- **Test (only with addresses we control):**
  1. Identify each identifier sink: signup, login, reset, invite, email change, domain auto-join/allowlist, SSO domain routing, `@mention`, share-by-email, slug/subdomain claim.
  2. With B registered as `x@proton.me`, try A-side requests using variants that normalise to it: `X@Proton.me`, `x@proton.me.`, JSON `\u`-escaped characters (`x\u0040proton.me`), fullwidth/compat chars, `ı`/`İ` where the local part has `i`. Watch: does reset/invite/magic-link go to the **typed** variant while the lookup found B? Does signup with a variant create a second account that later merges with B's identity (SSO/OAuth by email)? Does an invite for a variant get accepted by B's account?
  3. Domain checks: auto-join "anyone @corp-domain" or SSO routing by domain: does `a@corp-domain.` or an encoded-word whose decoded domain is the allowed one get through? Delivery-side proof needs **our own domain** (needs the user's approval). Until then, stop at the server-side decision (response says "joined"/"routed to T2's IdP") and log a primitive.
  4. Slugs/org names: create T1 with a confusable/fullwidth version of T2's slug or custom domain; do links, SSO routing or invite pages resolve to T1?
- **Proof bar:** a token, invite, session or tenant membership for B's identity reaches A (mail lands in a mailbox we control under the variant) or two identities merge; control: an unrelated address gets the normal "unknown user" path.
- **Sources:** Heyes, Splitting the email atom (encoded-word/punycode parser differentials -> domain access-control bypass) https://portswigger.net/research/splitting-the-email-atom ; Barnett & Barnett, Lost in Translation: Exploiting Unicode Normalization (Black Hat USA 2025, PortSwigger top 10 2025 #4) https://portswigger.net/research/top-10-web-hacking-techniques-of-2025 ; GitHub dotless-i reset collision (reset sent to typed address) https://www.bugcrowd.com/blog/hacking-unicode-like-a-boss/

## T8. Front/back parser differentials on the authz path

- **What:** a gateway, middleware, BFF or validator decides authz on its parse of the request; the app acts on its own parse. JSON duplicate keys (`{"role":"viewer","role":"admin"}`), key truncation/comment smuggling, type switches (string vs array vs object vs number), Content-Type switches (JSON vs form vs multipart vs XML on the same route), query vs body precedence, path normalisation between proxy and app (`;`, `%2f`, `%2e%2e`, `..;/`, trailing slash, double slash, case), internal-only headers honoured from outside (Next.js `x-middleware-subrequest`, `X-Original-URL`, `X-Rewrite-URL`).
- **Why missed:** needs to know where the second parser is. Hunters spray payloads at the WAF; we target the **authz decision** only.
- **Test:**
  0. **404-layer attribution:** fetch 3 nonexistent paths at different depths, plus one with `;` and one with `%2f`. Different 404 bodies map the layers (CDN, gateway, app); an error page that echoes a rewritten path reveals the rewrite rule.
  1. Fingerprint the layers from headers, errors and JS (`Server`, `Via`, `x-powered-by`, Next.js/Express/Rails error pages, API gateway names, GraphQL server). Note which layer denies (403 body shape from gateway vs app).
  2. For each denied low-role write (from the `hunt-high` matrix) re-send once per variant: duplicate key (first/last order both ways), field as array `["admin"]`, as object, as `null`; same body as `application/x-www-form-urlencoded` and `multipart/form-data`; parameter in query and body with different values; path variant with `;x`, trailing `/`, `%2f`, upper-case segment.
  3. For each denied anon/low path behind middleware: one request with the framework's internal header (`x-middleware-subrequest` for Next.js < 15.2.3 / 14.2.25, `X-Original-URL` for IIS/Symfony-style rewrites). One request each, not a fuzz.
  4. GraphQL: alias/batch the denied field next to an allowed one; fragment on interface; `__typename` traversal.
  5. **CRLF into headers:** `%0d%0aSet-Cookie:%20bbm=1` and `%0d%0aLocation:%20/bbm` in redirect params and in values that end up in response headers (filename, language, `return_to`). One request each. Hit = an injected header in the response; it chains with cookie tossing (T11) or cache (T12).
     Also try a bare line feed (`%0aX-Bbm:%201`); some browsers accept it as a line break. Then add only the header the impact needs and show the effect in B's browser. Control: the same value without the newline stays inside the original header. Stored or shared-cache variants only where the policy allows cache testing. If the input reaches an upstream request instead, report the header injection with a harmless header; never send `Transfer-Encoding` or `Content-Length` and never a double CRLF, because a desync can hit other users. Not lab-tested. Source: PortSwigger, response header injection https://portswigger.net/research/response-header-injection
  6. **Next.js Server Actions** (precondition: `Next-Action` requests in history or action IDs in public chunks): replay an action of A as B with A's object ID, then without a session, one request each. A page that checks auth does not protect its actions. Proof: read-back shows the effect; control: the same call with a random object ID fails. Stop at one action per class of object. Rule fit OK. Not lab-tested.
- **Proof bar:** the denied action takes effect (read-back) with the variant, same identity; control: the plain request stays denied. If the variant only passes a WAF and the app still denies, it is nothing; if it passes a WAF and the app allows, it is a WAF bypass -> stop and log.
- **Sources:** Bishop Fox, JSON interoperability (duplicate keys, truncation, multi-tenant privesc lab) https://bishopfox.com/blog/json-interoperability-vulnerabilities ; joernchen, Parser Differentials (OffensiveCon 2025, top 10 2025 #10) https://www.offensivecon.org/speakers/2025/joernchen.html ; Assetnote, Nginx/Apache path confusion auth bypass (PAN-OS CVE-2025-0108) https://www.assetnote.io/resources/research/nginx-apache-path-confusion-to-auth-bypass-in-pan-os ; Assetnote, Next.js middleware bypass CVE-2025-29927 https://www.slcyber.io/research/doing-the-due-diligence-analysing-the-next-js-middleware-bypass-cve-2025-29927 ; Orange Tsai, Confusion Attacks (ACL bypass with `?`) https://blog.orange.tw/posts/2024-08-confusion-attacks-en/

## T9. ORM / query-filter leaks

- **What:** list/search endpoints that pass client filter keys into the ORM: Django `field__rel__field__startswith`, Rails Ransack `q[user_email_cont]`, Prisma `where` JSON (`{"createdBy":{"password":{"startsWith":"a"}}}`), Sequelize/TypeORM operator objects, PostgREST/Hasura/GraphQL `where` inputs, OData `$filter`/`$expand`. Relational filters reach fields of related objects (owner's email, API token, other tenant's rows) that the serializer never returns.
- **Why missed:** the response only shows our own allowed rows; the leak is a **boolean oracle** (row present or not) that you must think of asking.
- **Test:**
  1. From the JS and Caido history, list endpoints with structured filter/sort params; note the framework (Ransack `q[...]`, `__` lookups, JSON `where`).
  2. Add one relational filter that is always true for our own row (`owner.email` startsWith our own first char) and one that is false. Row present vs absent = oracle confirmed (2 requests).
  3. Point it at a **secret field of our own objects first** (A's API token hash, B's marker via a shared relation where B is related to A legitimately, e.g. B as co-member). Leak 3-4 characters of a marker we planted, then stop. Sort-by-related-field is a second oracle when filters are locked down.
  4. Cross-tenant only if a relation crosses tenants (shared users, global tags, marketplace objects).
- **Proof bar:** 3-4 characters of a secret/private value (our planted marker or token) recovered through the oracle, with the direct read of that field denied; control: the same filter on a non-related field is rejected or ignored. Rate: ≤ 40 requests total at 1 rps.
- **Sources:** elttam, plORMbing your Django ORM https://www.elttam.com/blog/plormbing-your-django-orm ; elttam, Prisma time-based https://www.elttam.com/blog/plorming-your-primsa-orm ; elttam, ORM Leaking More Than You Joined For (top 10 2025 #2) https://www.elttam.com/blog/leaking-more-than-you-joined-for

- **Deny-list bypass:** when a filter on secret field `F` is blocked but field `A` is allowed, try one path that passes through `A`, such as `A__F__startswith=<first character of our own marker>` (some ORMs drop a segment that is not a relation). Proof: the row follows our planted value while the direct filter is denied; control: a wrong character gives no row and a non-existent field errors. Stays inside the 40-request limit. Not lab-tested. Source: elttam, above.

- **NoSQL operators (Mongo/Mongoose-style backends):** JSON bodies `{"password":{"$ne":null}}` on login for our own account B, query strings `field[$ne]=x` / `field[$regex]=^a`, filters `{"owner":{"$ne":"<A id>"}}`. Proof on login: one request logs in as B without B's password. Proof on filters: B's marker rows appear for A. A `$regex` prefix oracle on a secret field is gadget `enumeration`; stop at a 2-request proof (correct vs wrong first character of our own marker), since character-by-character extraction is brute force.

## T10. Flag-gated and unreleased features

- **What:** features behind client-side flags, staged rollouts, "beta"/"labs" toggles or plan flags, whose APIs are already deployed. New code with the least-hardened authz (in our experience most SaaS hits sat in features less than 12 months old).
- **Why missed:** the UI never shows them; hunters who read the JS look for endpoints, not flags.
- **Test:**
  1. `tools/jswatch <slug>` report: flags section, feature-flag SDK bootstrap payloads (Statsig, Unleash, GrowthBook, Split and similar), `isEnabled('...')`, `features.*`, `beta`, `labs`, `internal`. Shipped GraphQL operations nobody calls (one program shipped over 150).
  2. Flip the flag client-side in playwright-cli (`eval` on the store / localStorage, or a Caido match-and-replace on the bootstrap response) and drive the hidden UI so Caido records the real request shapes. Build the `hunt-high` matrix for those endpoints with `tools/authz-diff`.
  2b. Same trick for **role-gated UI**: as the low role, rewrite only the response of the app's own permission/menu/bootstrap call in our browser (playwright route mock or Caido match-and-replace: role, permission codes, menu entries) so the SPA mounts the admin modules. Nothing changes on the server; the requests the hidden UI then sends carry the real low-role token. Let it navigate (reads), trigger writes one at a time by hand, and add every new endpoint to the matrix. A module that stays blank needs its permission code from the JS (route-to-permission map), not more guessing. Router guards (`beforeEach`, `meta.requiresAuth`, `<ProtectedRoute>`) read the same rewritten response. Start from `work/perm-tree.md` (hunt-high §1): each key the low role lacks names the module to open. The finding is only ever a server answer to the low role's real token.
  3. Check that the program counts unreleased features (Google did; many say "only production features"). Note it in `work/policy.md`.
- **Proof bar:** same as any authz finding, on the hidden endpoint. The flag flip is setup, not the bug.
- **Sources:** Critical Thinking Ep. 114, SPA hacking playbook (feature flags hide whole features) https://blog.criticalthinkingpodcast.io/p/hackernotes-ep-114-single-page-application-hacking-playbook ; Ep. 178, Brutecat: Google bug in a not-yet-rolled-out feature found by flipping flags https://blog.criticalthinkingpodcast.io/p/hackernotes-ep-178-hacking-google-with-ai-670k-in-bounties-with-brutecat ; Ep. 185, JS-leaked `/adminuser/{id}` mass assignment https://blog.criticalthinkingpodcast.io/p/hackernotes-ep-185-bug-bounty-village-at-def-con-34-with-harley-kimball-ariel-garcia

## T11. Client-side trust: OAuth popups, CSPT, cookie tossing

- **What:** (a) OAuth/connect popups whose callback page posts the code/token with `postMessage(token,'*')` or to `window.opener` without checking who opened it. (b) **CSPT2CSRF**: the SPA builds an API path from a URL/JSON value (`/api/items/${id}`); `id=../../admin/users/x/delete` makes the victim's front end send an authenticated, CSRF-token-carrying request to a route we choose. (c) **Cookie tossing**: a subdomain we legitimately control *inside the target's domain* (our own tenant subdomain with custom HTML/JS: help-center themes, career pages, landing pages, `<tenant>.app.com`) sets a `Domain=.app.com; Path=/oauth/callback` cookie that pins our session onto the victim's OAuth/connect flow.
- **Why missed:** needs a browser and a second account in a real flow; header-only testers never see it.
- **Test:**
  1. (a) `grep` the JS (`tools/jswatch`) for `postMessage(`, `window.opener`, `addEventListener('message'`; in playwright-cli, open the connect/login popup from a local attacker page (`file://` or `127.0.0.1` page served from the scratchpad, never an external host) and log every message received. Token/code in a message to a `*` origin = candidate.
     Also check embedded frames and widgets, not only popups: a listener that trusts `event.source` alone can be reached by re-navigating the trusted inner frame and sending one message; a suffix or wildcard origin check counts as weak. Proof: B's token arrives on our local page, or B's app performs the chosen action (read-back); control: the same message from an unrelated window is ignored. Stop at one token or one action on our own account. Not lab-tested. Source: MSRC, postMessage trust https://www.microsoft.com/en-us/msrc/blog/2025/08/postmessaged-and-compromised/
  2. (b) In the JS, find fetch/axios calls that interpolate route or query params into the path. For each: set the param to `..%2f..%2f<other route>` as A in the browser, watch Caido for the rewritten request. A state-changing sink reachable with B's click = CSRF despite tokens.
  3. (c) Only when the program gives tenants a subdomain on the app's registrable domain with custom script/HTML: from our tenant page, set a cookie scoped to the parent with the OAuth/connect callback path, then have victim B (our account) start "Connect X". Does B's callback run in A's session (A gets B's linked account/token)?
- **Proof bar:** B's browser (playwright-cli session for B) performs the flow; A ends up with B's token/code/linked account, or B's front end performs a state change A chose. Video ≤ 2 min (`evidence-hygiene`). Control: the same flow without the attacker page/cookie works normally.
- **Sources:** Doyensec, CSPT2CSRF https://blog.doyensec.com/2024/07/02/cspt2csrf.html and CSPT resources https://blog.doyensec.com/2025/03/27/cspt-resources.html ; Snyk (Elliot Ward), Hijacking OAuth flows via cookie tossing (top 10 2024 #10) https://labs.snyk.io/resources/hijacking-oauth-flows-via-cookie-tossing/ ; phlmox, ATO via wildcard postMessage in login popup https://phlmox.medium.com/account-takeover-via-postmessage-3c493c6d1354 ; Fedotkin, Cookie Chaos (prefix bypass via cookie parser differentials) https://portswigger.net/research/zakhar-fedotkin

## T12. Cache deception and edge normalisation (only where policy allows)

- **What:** the CDN decides cacheability on its parse of the path (static extension, `/static/` prefix, delimiter `;` `!` `%23` `%3f`, encoded traversal), the origin routes the same URL to a private API. B visits a crafted URL; the private response gets cached; anon fetches it.
- **Why missed:** many programs forbid cache poisoning, and hunters fire it at shared pages. Deception on a unique path for our own victim account is quiet and allowed more often; check `work/policy.md`.
- **Test:** for a private endpoint returning B's token/PII (`/api/me`, `/settings`), one request each as B with: `/api/me;x.css`, `/api/me%2f..%2fstatic.css`, `/static/..%2fapi/me`, `/api/me/x.js`, each with a unique cache-buster. Look at `Age`, `X-Cache`, `CF-Cache-Status`. If one says HIT/stored, fetch the same URL anon once.
- **Proof bar:** anon response contains `B-PRIV`/B's token; control: the plain private URL anon is 401. Then `hunt-chains` #5.
- **Sources:** Kettle, Gotta cache 'em all (delimiter and normalisation discrepancies) https://portswigger.net/research/gotta-cache-em-all ; Harel, ChatGPT ATO via wildcard cache deception https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html ; zhero, Next.js cache and chains (CVE-2024-46982) https://zhero-web-sec.github.io/research-and-things/nextjs-cache-and-chains-the-stale-elixir

## T13. Trusted context headers and role flags from the client's own JS

- **What:** the client's API wrapper sets app-defined headers (`X-Tenant-Id`, `x-project-id`, `X-Org`, `is-*`, `x-internal`, `x-role`, `x-impersonate`) and the backend trusts them. T8 covers only forwarded-host and middleware headers. OneUptime CVE-2026-30956 (number from a news summary, verify): a low user forged an `is-multi-tenant-query` plus a `projectid` header and got cross-tenant data and reset tokens.
- **Test:** collect header names the client sets (`tools/jswatch` output, grep `headers:`, axios/fetch interceptors, `setRequestHeader`; keep app-specific names). On a low-role request that works, add each header once with B's tenant/project id; then boolean-looking ones (`is-*`, `x-admin`, `x-internal`) set to true. One header per request.
- **Proof bar:** the response holds B's data or a higher-privilege action takes effect (read-back). Control: the same request without the header and with a random id both fail. Stop at proof; whether the gateway strips the header is not tested.

## T14. Direct-backend pass (Cognito, Supabase/PostgREST, Firebase, Hasura)

- **Hard fit check first:** the backend host (`<ref>.supabase.co`, `cognito-idp.<region>.amazonaws.com`, `*.firebaseio.com`, a Hasura URL) must be in `scope.yaml`. Otherwise it is a support host: not tested, and do not ask the enforcer for it. Public keys (Supabase anon key, Cognito client ID, Firebase config) are meant to be public; using them is not a finding.
- **Test (own tokens, A vs B):**
  1. Cognito: with A's access token call `UpdateUserAttributes` on a `custom:` attribute that defines role, tenant or plan; does the app honour it (A's `/me` read-back)? Never touch B's attributes.
  2. PostgREST: `GET /rest/v1/<table>?select=*&limit=1` with A's JWT for each table seen in client calls; compare with B's marker rows. Views without `security_invoker` show other tenants' rows. Insert/update only on own rows to prove a missing policy, then delete.
  3. Firebase: read/write rules per path with A's token against B's marker path. Hasura: `x-hasura-role` and `x-hasura-user-id` headers vs the JWT claims.
- **Proof bar:** cross-account rows or an effective role change. Control: the same call with no JWT, and B's id filter on a table that has RLS, are denied.

## T15. Client-signed and client-encrypted requests

- **What:** request bodies or headers (`sign`, `signature`, `x-sig`, `nonce`+`timestamp`, an AES blob) computed in the client. Everyone who only replays gets signature errors and moves on, so the API behind it is barely tested.
- **Test:**
  1. In the bundle, find the function that builds the value (grep `CryptoJS`, `subtle.sign`, `hmac`, `md5(`, `sha256(`, `encrypt(`).
  2. `tools/clientside open`: hook it and log its plaintext input, key/IV and output for our own requests.
  3. Write a ~20-line stdlib re-signer (`hmac`/`hashlib`; AES: same key/IV logic) in `findings/<id>/` that applies the same steps to our tampered body. Check it reproduces one captured signature exactly before using it.
  4. Run the normal authz matrix through the re-signer (A/B/anon, one request each).
- **Proof bar:** a key shared by all clients is not a finding by itself. It is one when the server trusts signed fields for authz (tenant, price, role, user id) and a re-signed tampered value takes effect (read-back), or when a server-side secret leaks. Control: the tampered body with the old signature is rejected.

## T16. Rendering sinks: server-side templates and HTML→PDF

- **What:** fields rendered server-side: email/notification templates, invoice and report PDFs, export filenames, workspace names in mails, webhook payload templates.
- **Test (own objects, own inbox, in band):**
  1. **SSTI:** put `{{7*7}}${7*7}<%= 7*7 %>#{7*7}{{7*'7'}}` in a field of our own object, trigger the render to our own inbox or PDF, look for `49` or `7777777`. If only errors come back, use the error-based probe in hunt-injection §3. Stop at the evaluation proof. One harmless read of the template context (e.g. the engine's config object name) or a command only where the program explicitly asks for RCE proof.
  2. **HTML→PDF:** put `<iframe src="file:///etc/hostname">`, `<img src="http://127.0.0.1:<port>/">` and `<link rel=attachment href="file:///etc/hostname">` into content that ends up in a PDF, then read our own downloaded PDF. No OOB. Internal fetches: hunt-ssrf in-band rules.
- **Proof bar:** evaluated expression, local file content, or an internal response rendered into our own document. Control: the same field with plain text renders literally.

---

## Picking tactics per target (10-minute triage)

| target trait (from `work/surface.md`) | tactics first |
|---|---|
| checkout, approvals, onboarding, ownership transfer, conversions | T1 |
| trial, plans, seats, credits | T2, T1 |
| dashboards, reports, saved filters, automations, AI context | T3, T4b |
| webhooks, websocket/SSE, notifications, activity feed, digest mails | T4a |
| import/export, templates, duplicate, move between projects/orgs, share links | T5, T3 |
| users in several orgs, per-org SSO/MFA/IP rules | T6 |
| email-based login, invites, domain auto-join, custom slugs/subdomains | T7 |
| Next.js/edge middleware, API gateway + microservices, GraphQL gateway | T8 |
| filter/sort/search APIs (Rails, Django, Prisma, Hasura/PostgREST, OData) | T9 |
| feature flags / beta / labs in the JS, internal GraphQL ops shipped | T10 |
| OAuth connect popups, tenant subdomains with custom HTML, SPA path building | T11 |
| CDN in front of private API, policy allows cache issues | T12 |
| app-defined headers in the client wrapper (tenant/project/role flags) | T13 |
| client calls Cognito, Supabase/PostgREST, Firebase or Hasura directly | T14 |
| signature/nonce headers or encrypted bodies built in the client | T15 |
| PDFs, invoices, reports, templated mails or exports built from our input | T16 |
| Mongo-style JSON filters or `[$ne]` query params | T9 (NoSQL) |


Time box: 45 min per tactic per target (same as a chain link). Two tactics without a primitive -> back to `hunt-high` stop rules. A tactic counts as run only with `work/state-<feature>.md` and at least one live before/after read-back on own objects. If source review killed it, cite the guard line and do one live confirmation. Building the fixture a tactic needs (throwaway product, second org, an object in each state, waiting out a trial or expiry) is part of the tactic. "Needs a throwaway product" is a setup step, not a leftover.

## Before writing it up

`triage-validation` (by-design check: plan/trial behaviour and event payloads are often documented), then `report-writing`. The title names the end impact, not the technique ("Viewer reads private deal amounts via webhook payload", not "parser differential").
