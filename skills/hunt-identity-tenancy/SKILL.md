---
name: hunt-identity-tenancy
description: Hunt bugs that cross the identity or tenant boundary instead of a role boundary - SSO/OAuth email-claim trust and account linking (nOAuth, pre-account takeover), SAML/SSO tenant binding, domain claim and multi-SSO context switching, SCIM and JIT forced tenant join, invite and email-change takeover, stale credentials after offboarding, API key scoping and mass assignment on tenancy fields, tenant routing confusion, password-reset poisoning proven without OOB. Use when a target has SSO/SAML/OIDC login, "Sign in with Microsoft/Google", SCIM, domain verification or auto-join, invites, email change, API keys or multi-org accounts, and whenever an engagement's same-tenant RBAC tests are exhausted.
---

# Hunt identity and tenancy boundaries

Reference text. Our validated findings so far are mostly "in-tenant role X can do Y" (Medium/P3). Programs pay High/Critical when **another identity or another tenant** falls: ATO of a user or org owner, membership forced into a tenant, a credential that outlives its owner, a key that reaches past its tenant. Use your own test IdPs (a local SAML/OIDC instance, an Okta or Entra dev tenant); the kit that drove them is not part of this repository.

Related skills: `hunt-oauth` (redirect_uri, state, code theft), `hunt-auth-bypass` (SAML XSW/signature stripping, legacy protocols), `hunt-ato` (generic ATO taxonomy), `hunt-mfa-bypass`, `hunt-api-misconfig` (mass assignment mechanics), `hunt-idor` (object-level authz). This skill owns **which identity or tenant the app binds to**, not token cryptography.

## 0. Policy gate (add to `work/policy.md`)

- Is SSO/SAML/SCIM on a tier we can reach for free (trial counts)? If it needs a paid tier, note it as tier-gated and move on (docs/operating-rules.md: free and trial only).
- Copy verbatim any exclusions that hit this class. The usual ones: "pre-account takeover" or "account squatting", "requires victim interaction", "email verification bypass" without impact, user/email enumeration, "issues in third-party IdPs", "host header injection" without a token leak, "missing session invalidation" (many programs exclude logout/password-change session issues unless they cause concrete exposure).
- **Domain claims:** never claim or verify a domain we don't own. To show that the target accepts an unowned claim, use our own test domain or the IANA-reserved `example.com`/`example.org` (no real owner), and stop at the first screen that shows acceptance. Never a real company's domain, including the platforms' alias mail domains and public mail providers.
- **Victims are always our own accounts.** The "victim" email an attacker IdP asserts is our own account B on the target. Never assert, invite, reset or SCIM-provision an address we don't own.
- Third-party IdP traffic (Okta/Entra pushing SCIM, fetching metadata) leaves from the IdP's servers. That is normal product use of the program's documented integration endpoint; note it in `policy.md`. Our own requests to the target always go through the chain.

## 1. Setup

| identity | role |
|---|---|
| **A** | attacker, owner of tenant T1, controls **IdP-A** (local SAML instance on :9444, or Okta/Entra) |
| **B** | victim, owner of tenant T2 (separate signup, separate alias), optionally its own **IdP-B** (second local instance on :9445) |
| **L** | lowest role in T1 (member/viewer/guest) |
| **M** | member of T2 invited by B (for "member -> owner" and offboarding tests) |
| anon | no session |

- Markers: put `B-PRIV-<rand>` into an object only B can read in T2 (a private project name, a profile field, an API key name), and `A-PRIV-<rand>` into T1. ATO is proven when A's session reads `B-PRIV`. A 200 status alone proves nothing.
- Before every test, write down **what the target keys identity on**. Read the login/callback responses, `/api/me`, the JS bundle (search `sub`, `oid`, `tid`, `email_verified`, `idp`, `connection`, `issuer`, `entityId`, `domain`, `autoJoin`, `jit`, `scim`, `invitation`, `token`), and the SSO settings UI. Candidate keys: email, `sub`, `oid`+`tid`, NameID, Issuer, a connection ID, a domain. A bug usually sits where two keys disagree.
- Record the A/B/L/M accounts and IdP state in `work/accounts.md`; secrets go to `secrets/<program>-accounts.env`.

## 2. Classes

Each class lists: why it pays, prerequisites, test steps, signals, validator, false-positive traps, policy gotchas.

### 2.1 SSO email-claim trust and account linking (nOAuth, pre-account takeover) -> Critical ATO

- **Why:** zero-click ATO of any user whose email we can assert, org owners included. MFA is skipped because the IdP login is trusted. nOAuth: 9 of 104 Entra multi-tenant apps were still vulnerable in Jun 2025 (Semperis).
- **Prereq:** an IdP where we set the email freely: Entra user `mail` attribute, Okta admin-created user without activation mail, local SAML IdP (any NameID/attribute). The target must offer that IdP type as social or "any OIDC/SAML" login.
- **Test:**
  1. B signs up with password (email `b@`). A logs in through "Sign in with Microsoft/Okta/OIDC" as an IdP user whose asserted email is `b@`.
     - Lands in B's account with no link confirmation, password prompt or email code -> **Critical**.
     - Gets a "link account?" step: check whether the link is confirmed by B's password or B's mailbox, or only by a click in A's session.
  2. Check `email_verified=false` (Okta OIDC can emit it) and an unverified Entra `mail`. Is either accepted?
  3. **Pre-account takeover:** A first creates the account via the IdP asserting `b@`, then B signs up with a password for `b@` (or via another provider). Does A's IdP session, IdP link or API token survive and reach B's later data? Also the reverse: A signs up with password `b@` without verifying, then B logs in via a real IdP. Does A's password still work?
  4. **Email change at the IdP:** log in as `attacker1` (email `a2@`) to create a target account, then change `attacker1`'s email at the IdP to `b@` and log in again. Does the target re-key the session to B?
  5. Check what is keyed: is it `email` alone, or `sub`/`oid`+`tid`? Log in with two different IdP users that share one email.
  6. **2026 claim-binding variants:** a validly signed token from IdP A whose `sub`/email equals a user under IdP B or tenant B (issuer not part of the key; n8n CVE-2026-59208 [S]); `preferred_username` or any mutable claim used as the account key; a refresh token of a deactivated user still redeemable (all with our own IdP kit and own accounts only).
- **Signals:** an Entra app using the `/common` or `/organizations` authority; users unique by email; the callback sets the session cookie directly; "Continue with SSO" asks only for an email; the same account reachable via password and several IdPs.
- **Validator:** a script drives the IdP login as A's IdP user (playwright for the IdP part), then uses the target session from the callback to call `/api/me` and B's private object, and asserts `B-PRIV` in the body. **Negative control:** the same flow with the IdP asserting `c@` (an alias with no target account) creates a new empty account, or an unrelated email gives no access to B. Run once more after B enables MFA: if it's still Critical, say so.
- **FP traps:** the target asks B (via B's mailbox or password) to confirm the link; the landing is a new empty account that merely shares the email; the IdP itself verified the email (Google consumer accounts are verified, so logging in with our own Gmail is not a bug); the target documents that SSO matching is restricted to domains the tenant verified and our test only worked for our own verified domain.
- **Policy:** pre-account takeover (step 3) is often excluded or rated Low because the victim must sign up later; check before investing. nOAuth-type findings are rarely excluded.

### 2.2 SAML/SSO tenant binding, domain claim, multi-SSO context switching -> cross-tenant ATO (Critical)

- **Why:** an assertion from the attacker's IdP logs into another tenant, or the attacker attaches their IdP to the victim's domain. Org-wide ATO; the victim tenant's MFA is irrelevant. Prowler GHSA-h8m9-jgf8-vwvp (tenant recomputed from the asserted email domain); Doyensec multi-SSO Cognito (an IdP identifier claimable without domain proof); PortSwigger "SAML roulette".
- **Prereq:** SSO configurable on a free/trial tier in **both** T1 and T2, our local IdP (two instances = two keys and entityIDs), and ideally our own domain (your own test-IdP kit).
- **Test:**
  1. Configure IdP-A on T1 and IdP-B on T2. Positive controls: each IdP logs its own user into its own tenant.
  2. **ACS shape:** is the ACS URL/entityID global (`/saml/acs`) or per tenant (`/saml/<tenant>/acs`)? On a global ACS, what selects the tenant: Issuer, Audience, RelayState, a cookie, the NameID's email domain?
  3. From IdP-A, assert NameID/email = B's user, IdP-initiated to the global ACS, then to T2's ACS, then with `RelayState`/tenant hint set to T2. A session in T2 means the binding is broken.
  4. Set IdP-A's Issuer to IdP-B's entityID (IdP-A key, wrong issuer). The SP must reject it because the key doesn't match; accepting means the cert isn't bound to the issuer.
  5. **Multi-SSO / IdP discovery:** where login asks "your email or org slug" and routes to an IdP, can T1 register an IdP identifier, connection name or "email domain hint" equal to T2's, or to a domain T1 doesn't own? Does the router then send B's users to IdP-A? Doyensec's Cognito case was exactly this: the identifier was claimable with no domain proof.
  6. **Domain claim:** how does the target verify a domain (DNS TXT / mail to an admin@ address / none)? Can T1 claim a domain T2 already verified? Can T1 claim a domain whose users exist in T2, and does that pull them into T1 (auto-join, forced SSO)? Use our own domain or `example.com` (§0), and stop at the acceptance screen.
  7. Only after fingerprinting the SP's SAML library from error messages: signature-wrapping and comment injection with a held response (`hunt-auth-bypass`).
- **Signals:** "Enterprise SSO", "Verify domain", "Require SSO for @domain", JIT provisioning, a single global ACS, an IdP chooser keyed by email domain.
- **Validator:** IdP-A issues one assertion for B's email (log in `log.jsonl`); the script posts it to the ACS through the chain, follows the redirect, calls `/api/me` + B's object, and asserts `B-PRIV` and T2's tenant ID. **Negative control:** the same assertion signed by an unconfigured key (a fresh `--state`) must be rejected, and an assertion for B posted to T1's per-tenant ACS must not yield a T2 session.
- **FP traps:** landing in a *new* user inside T1 with B's email (JIT into the attacker's own tenant is by design); "domain verification pending" states that grant nothing; the SP accepting an unsigned response only in a test/"draft config" mode that only the admin can trigger.
- **Policy:** some programs exclude "SSO misconfiguration by the customer". Make clear the victim tenant configured nothing wrong.

### 2.3 SCIM and JIT / forced tenant join -> ATO or tenant takeover (High/Critical)

- **Why:** SCIM writes identity attributes with admin authority. An email change through SCIM without verification, or a SCIM create that captures an existing global account, moves the victim's login into the attacker's tenant. Doyensec "SCIM Hunting" (2025); Flowise GHSA-cffm-583c-vffr.
- **Prereq:** SCIM on a reachable tier, with a SCIM token for T1 (settings UI). Hand-made SCIM requests from bb-toolbox through the chain, or Okta pushing.
- **Test:**
  1. **Token authz:** can L read, create or rotate the SCIM token (`/scim/v2` settings, GraphQL `scimToken`)? Does a T1 SCIM token work on `/scim/v2/Users` of T2 (tenant from the token, or from the path)?
  2. `POST /scim/v2/Users` from T1 with `userName`/`emails` = B's email, where B already exists as a global user. Is B's existing account joined to T1 without B accepting? On B's next login, does B land in T1 (and does T1's admin now control B, e.g. by forcing T1's SSO onto B)?
  3. `PATCH /scim/v2/Users/<A's user>` setting `userName`/`emails[primary]` to B's email: is the change applied without email verification? Then log in as B via password or SSO and see where that lands; also log in through T1's IdP as the renamed user. Does it reach B's personal data?
  4. Write `active:false`/`DELETE`: are the user's sessions, API tokens and OAuth grants revoked (§2.5)?
  5. Write fields SCIM shouldn't own: `roles`, `groups` with T2 group IDs, `externalId` collisions, `urn:...:enterprise` manager pointing to T2 users.
  6. **JIT/auto-join:** "anyone with @domain joins automatically". Can T1 enable it for a domain it hasn't verified? Does a new SSO login with an unverified email at our IdP auto-join T2?
  7. **Provider-ID namespace collision and global-email link:** create a SCIM token or provider with the ID of an existing SSO/OIDC provider (own tenant only; better-auth scim CVE-2026-67330 [S]); `POST /Users` with the email of our own second account from another workspace: does it link the global user or change the global email instead of creating a tenant-scoped identity?
- **Signals:** SCIM docs, a token in settings, `externalId` in user JSON, an "auto-join"/"domain capture" toggle.
- **Validator:** SCIM request (bearer from env) -> then B's login via the target's normal login API -> assert B's session shows `tenant_id == T1`, or that A's admin API lists B. **Negative control:** the same SCIM call with an email of an account that does not exist creates a new pending user only; the T1 token on T2's path returns 401/404.
- **FP traps:** the target creates a *separate* tenant-scoped identity with the same email (multi-identity-per-email designs, e.g. Atlassian-style managed accounts are documented); the join needs B's acceptance mail; the effect stays in T1's directory only.
- **Policy:** SCIM tokens are admin credentials, so "admin can do X with SCIM" is not a bug unless X crosses tenants or affects a global account.

### 2.4 Invite and email-change flows -> member or owner takeover (High)

- **Why:** an invite token is a bearer credential for an identity plus a role; email change is the classic ATO pivot.
- **Test (own accounts only):**
  1. As L (or a removed member), list pending invites through every surface (`/invitations`, GraphQL `invitation` node, export, audit log). Are tokens, accept URLs or role IDs exposed? A leaked token for a higher role = escalation; for another tenant = cross-tenant join.
  2. Token binding: accept B's invite (sent to `m@`) while logged in as A. Does it bind to the session user (A joins T2) instead of to `m@`? Does the token still work after revoke, after expiry, after `m@` accepted, or in another org (shared hash across orgs)?
  3. Invite tampering: edit a pending invite's email or role (PATCH/resend). Can an Admin invite someone as Owner, or re-invite themselves as Owner? Can L send an invite at all, or change the role in the invite body?
  4. SSO activation without the invite token: does "log in with SSO" as `m@` activate the pending invite without the token (Flowise)?
  5. Email change: is a password/MFA step required? Is the confirm token bound to the new address, or can a token issued for `x@` confirm `y@`? Does the old address get a notice and a revert link? Do old sessions, API tokens and reset tokens die? Is the change applied before confirmation (unverified email used for login, SSO matching, or invite matching)? Does changing email to `b@` (B's address, unconfirmed) let A receive B's invites or SSO identity (chain with §2.1)?
- **Signals:** invite token in the URL path, `invite_code` in JSON, email change form without a password field, `email` writable in `PATCH /me`.
- **Validator:** the attacker action, then an assertion via API that A (or `m@`'s replacement) is a member of T2 with role X and reads `B-PRIV`. **Negative control:** the same accept with a revoked invite or a token for another org is rejected.
- **FP traps:** invite links documented as transferable ("anyone with the link can join"); an email change that needs the confirmation link and does nothing before it; role escalation that is within the inviter's own allowed set.

### 2.5 Stale credentials after offboarding (High only with admin or long-lived capability)

- **Why:** an ex-employee or demoted admin keeps tenant access with no indicator for the owner.
- **Test matrix:** for M (or L), create every credential type first: session JWT, refresh token, PAT/API key, OAuth app grant, MCP/AI connector grant, websocket, scheduled export or job, webhook, share/export link, SCIM-created session. Then apply each transition in turn: **remove from tenant, demote admin to member, password change, MFA enable, SSO enforced, SCIM deactivate, email change**. After each, replay every credential through the chain.
- **High when:** a removed/demoted *admin* keeps admin actions, or a removed member keeps data access for >24 h through a PAT, refresh token or grant the owner can't see or revoke. Session cookies that live until expiry are usually by design.
- **Validator:** a credential captured before the transition still returns `A-PRIV` or performs an admin write after the transition. **Negative control:** the same request with a credential created *after* the transition (or by a never-member) gets 401/403.
- **FP traps:** documented behaviour ("API keys belong to the workspace, not the user"; check the docs first, ToB brocard #5); access-token TTL of minutes; credentials the owner can see and revoke in the UI (weaker, frame as Medium).

**2.5b Privilege-change persistence and sibling logins (High when a gate is skipped or an old artefact keeps higher rights)**
- **Persistence:** as member M (A is our own admin) mint a session S, API key K, magic link or invite L, export link E. A lowers M's role, then removes M; after each step replay S, K, L, E on a read and one write. Reverse: mint L as a low role, A promotes M, redeem L. Hit = the artefact still works at the old or a higher level. Control: a fresh login at the same level is gated.
- **Sibling-login matrix:** list every login surface (main host, magic-link host, mobile API, legacy SSO, partner portal) and which factor each enforces (MFA, step-up, SSO-only) for the same identity; one row per host in `coverage.tsv` with class `login-surface`. Hit = a gate enforced on one host is skipped on another. A magic link minted as free user and redeemed after promotion to superadmin skipped the Duo gate on a sibling host (CT Ep.185 chain). See also `hunt-mfa-bypass`.

### 2.6 API key scoping and mass assignment on tenancy fields (High when it crosses a tenant, mints admin, or unlocks a paid tier)

- **Test:**
  1. With a minimal-scope key (read-only, one project), call key management: create a child key with wider scopes, list/revoke other users' keys, read unmasked keys. A published case: a low-scope key minted a wider one.
  2. Does a T1 key work against T2 objects when the tenant comes from a path/body/header instead of the key?
  3. On every PATCH/PUT of org, user, member, key and invite objects, add the fields GET returns plus the usual tenancy fields: `org_id`, `tenant_id`, `workspace_id`, `owner_id`, `role`, `role_id`, `is_owner`, `plan`, `seats`, `features`, `sso_enforced`, `email_verified`, `verified_domains`, `scim_enabled`. Read back to see what stuck. Mechanics are in `hunt-api-misconfig`.
- **Signals:** keys with scope lists, `org_id` in request bodies, GET objects with fields the UI never edits.
- **Validator:** read the persisted field back (or exercise the gained capability) and assert the change. **Negative control:** a field the server correctly ignores (e.g. `id`) stays unchanged, and the same request from a fully scoped key in the other tenant is still denied.
- **FP traps:** the field echoes back in the response but isn't persisted; a "plan" flag that changes the UI only and every gated API still returns 402/403; a paid feature reached but not used beyond the proof (free-tier rule: prove it with one call, then revert).

### 2.7 Tenant routing confusion (High when cross-tenant)

- **Test:** with T1's session, put T2's ID in the path, in `X-Org-Id`/`X-Tenant-Id`/`X-Workspace-Id`/`X-User-Id`, in the body and in GraphQL variables, in each combination, and once with the header removed. Then duplicate keys (`{"org":1,"org":2}`, `org=1&org=2`), type changes (`"123"`/`123`/`[123]`), casing (`orgId`/`orgid`). Also custom domains: can T1 attach a hostname T2 already uses? Is the session cookie scoped to the apex while tenants serve content from subdomains?
- The enforcer checks scope against the **Host** header, so a Host swap to a non-scope name gets `403 bb-enforcer: out of scope`. That is a stop sign; use `X-Forwarded-Host`/`Forwarded`/`X-Original-Host` values instead (the enforcer passes those unchanged).
- **Validator:** T1 session + T2 ID -> `B-PRIV`; control: T1 session + T1 ID -> `A-PRIV`, and the T2 ID with no session -> 401.

### 2.8 Password-reset poisoning, proven without OOB (High with UI:R, Critical if the token leaks without a click)

- **Test (only for our own account B):**
  1. Request a reset for B with `X-Forwarded-Host: bb-poison-<rand>.invalid`, then `Forwarded: host=bb-poison-<rand>.invalid`, `X-Original-Host`, `X-Host`. Never a non-scope Host header and never an absolute-URI/Host mismatch: the enforcer scopes by Host, so those get a 403 stop (§2.7).
  2. Read the mail in our own mailbox (`tools/mail-latest`). If the reset link points to `bb-poison-<rand>.invalid`, the token would go to the attacker host on click. **Never open the poisoned link**; `.invalid` never resolves, so no OOB is needed and none is used. The mail itself is the proof.
  3. Also check: token in the reset response body or a redirect; token reuse after use; token valid after an email change or password change; token bound to the email rather than the user (request for `b@`, then B changes email to `b2@`: does the old token still reset the account?); a numeric or short token (do not brute-force; note entropy only).
- **Validator:** a script triggers the reset with the header, polls our mailbox, and asserts the link host == the poison marker. **Negative control:** the same request without the header gives the canonical host.
- **FP traps:** the marker appears only in a tracking-redirect parameter while the clickable link stays canonical; a host whitelist rewrites it; the link is built client-side from `window.location` (no server poisoning).
- **Policy:** "host header injection" without a token leak is a common exclusion. Report only when the reset or invite or magic-link token lands on the poisoned host.

## 3. Severity quick map

| result | typical rating |
|---|---|
| zero-click login as B (any user, owners included) via IdP email/SAML binding | Critical |
| attacker IdP or SCIM pulls B's global account into T1 / forces T1's SSO on B | Critical/High |
| invite or email-change flow gives owner/admin of T2 | High |
| reset poisoning with token on the attacker host after the victim's click | High (UI:R) |
| removed admin keeps admin capability; key minting wider scope | High |
| pre-account takeover needing a later victim signup | Medium/Low, often excluded |
| stale member session until normal expiry; enumeration | usually excluded |

CVSS: PR:N only when the attacker needs no account on the target (nOAuth via the attacker's own IdP usually qualifies as PR:N; an attacker tenant on the target is PR:L). S:U for same-app cross-tenant. Argue it per metric in `report-writing`.

## 4. Before writing it up

- Re-run from fresh accounts and a fresh browser profile, IdP config steps included. A triager must be able to rebuild the IdP side: give exact IdP settings, or attach our IdP metadata, cert and the issued assertion XML from `log.jsonl` (signed with the throwaway key). Never hand over a private key from `secrets/`.
- Delete test IdP configs, SCIM tokens and invites on the target after the report is handled, and log leftovers in the engagement notes.
- Unpaid primitive (an IdP identifier leak, an invite token visible to L without impact, an email-change notice missing)? One line in `notes/primitives.md`, tagged with what would unlock it ("needs JIT auto-join on same domain").
- Then `triage-validation` -> `report-writing` -> `evidence-hygiene`.
