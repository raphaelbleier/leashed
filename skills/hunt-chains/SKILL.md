---
name: hunt-chains
description: Chain low-value primitives into High/Critical - gadget taxonomy with GIVES/NEEDS tags (id-leak, token-leak, link-leak, open-redirect, oauth-redirect, html-injection, self-xss, csrf-gap, cache-key, xfh-routing, stale-credential, scope-overgrant, mass-assign, enumeration, padding-oracle, ssrf-blind, file-write, email-trust, idp-trust, invite-trust, webhook-out, export-unauth, app-trust ...), a catalogue of 37 proven chain shapes from public reports and research, the tag-query-test procedure with tools/gadget-index, and a 45-minute time box per missing link. Use at every denial or primitive that does not pay alone, at session start and before stopping on an engagement, and whenever hunt-high section 4 applies. Integration/third-party trust inside scope is covered by hunt-integrations.
---

# Hunt chains

Most single bugs we find are Low or Informative: an ID that leaks, a token that outlives a removal, a redirect, a reflected header. Programs pay for impact, and chains are how a Low gets there. This skill makes chaining a fixed routine, not a lucky afterthought.

In our own runs, dozens of tagged primitives were logged and none was ever used in a chain. Sessions parked candidates "without traffic" on reasoning alone and ended with "gadget-index: no pairs". Logging is not the bottleneck. Hunting the missing gadget is.

Same rules as everywhere (docs/operating-rules.md): own accounts only, A/B proof, no third-party OOB services (own receiver only with a valid `oob` capability), no scanners without the capability, no WAF bypass. Every link in a chain has to be proven on our own accounts; a chain with one hypothetical link is a hypothesis, not a finding.

## 1. Gadget taxonomy

Every primitive **gives** some gadgets and **needs** others. Tags are the shared vocabulary between `notes/primitives.md`, `tools/gadget-index` and `work/hypotheses.md`. `tools/gadget-index --tags` prints the live list; the tool is the source of truth if this table drifts.

| tag | GIVES (you have it when...) | typically NEEDED by |
|---|---|---|
| `id-leak` | a foreign object/tenant/user ID becomes known (list endpoint, WS event, export, error, URL, sequential IDs) | IDORs that are only blocked by unguessable IDs, "needs victim id" primitives |
| `token-leak` | a usable token, key, OTP or assertion value reaches the attacker | anything that accepts that token: replays, API calls, SAML ACS without Recipient check |
| `link-leak` | a capability URL leaks: export, invite, reset, presigned S3, share link (Referer, email forward, logs, list endpoint) | `export-unauth`, reusable verify/invite links |
| `open-redirect` | attacker-chosen redirect on a trusted host (incl. path-based, `//`, `\`, `@`, encoded) | `oauth-redirect`, SSRF filters that follow redirects, allowlisted-host checks |
| `oauth-redirect` | lax `redirect_uri` (prefix/path match, subdomain wildcard), `response_mode` switch, missing `state` | `open-redirect` or `html-injection` on an allowed host = code/token theft |
| `html-injection` | attacker markup rendered on the target origin, no script | dangling markup token theft, CSP gaps, form-action hijack, `self-xss` upgrade |
| `self-xss` | script runs only in the attacker's own session | `csrf-gap` (login CSRF), `cache-key`, `postmessage` |
| `csrf-gap` | state change or login reachable cross-site (SameSite=None, GET mutation, no token on JSON with text/plain) | `self-xss`, account-link flows, OAuth connect flows |
| `cache-key` | unkeyed header/param, or a private response cached (deception paths, extensions) | `xfh-routing`, `self-xss`, `html-injection` |
| `xfh-routing` | Host / X-Forwarded-Host steers routing or link generation | reset/invite mails, `cache-key`, SSO tenant routing |
| `stale-credential` | token, session, webhook or key survives removal, revoke, downgrade or password change | `export-unauth`, `role-escalation`, any read primitive for the ex-member |
| `scope-overgrant` | a token or role carries more scope than its grantor may hand out | persistence, admin-only routes reachable by bearer |
| `mass-assign` | server trusts a body field it should derive (user id, role, tenant, email, array instead of string) | `id-leak` (needs the victim's id), reset/email flows |
| `enumeration` | oracle: exists / belongs / matches / which tenant | targeting for `idp-trust`, `invite-trust`, IDOR on ids |
| `padding-oracle` | CBC padding error oracle on an encrypted token | `encrypt-oracle` or IV control to forge, decryption of held tokens |
| `encrypt-oracle` | endpoint encrypts or signs attacker-chosen text with the target's key | `padding-oracle`, signed-URL and cookie forgery |
| `ssrf-blind` | server fetches an attacker URL, response not shown | `ssrf-read`, `open-redirect` (filter bypass), `internal-surface` |
| `ssrf-read` | server fetches and the response is stored/shown (webhook last body, preview, import) | `open-redirect`, rebinding host (only where the program allows internal SSRF testing) |
| `file-write` | attacker file lands in a trusted store or path (upload key, import, temp file) | `html-injection` (served same-origin), `cross-tenant-write` |
| `email-trust` | an email address alone is treated as identity (JIT, OAuth email claim, auto-join by domain, support mailbox) | `invite-trust`, `account-link`, `idp-trust` |
| `idp-trust` | SSO/SAML/OIDC accepts an assertion it should not (missing Recipient/Audience/InResponseTo, email claim from multi-tenant IdP) | `token-leak` (an assertion), `enumeration`, `email-trust` |
| `invite-trust` | invite/join adds a user or role without real consent; invite link reusable or not bound to the address | `email-trust`, `xfh-routing`, `stale-credential` |
| `account-link` | attacker identity gets linked to the victim account (social login, SSO link, pre-hijack) | `csrf-gap`, `email-trust`, `invite-trust` |
| `webhook-out` | target sends attacker-chosen outbound requests or posts | `ssrf-blind`, `stale-credential` (keeps posting after removal) |
| `export-unauth` | export/download reachable with the wrong or no session | `link-leak`, `id-leak`, `stale-credential` |
| `secret-read` | low role reads a secret config value (signing key, API key, integration credentials) | anything that the secret authenticates: webhooks, integrations, `encrypt-oracle` |
| `cross-tenant-write` | a write reaches another tenant's object (even if blocked late) | `id-leak`, notification side effects |
| `low-role-write` | lower role performs a write the UI denies | `role-escalation`, integrity impact |
| `authz-oracle` | lower role reads data the UI hides, low value alone | `id-leak` consumers, targeting |
| `internal-surface` | internal/admin API documents, hosts or methods exposed to customers | any authz gap on them |
| `role-escalation` | any way to raise a role or make an admin grant one | `stale-credential`, `scope-overgrant` |
| `mfa-weak` | MFA factor reusable across accounts, skippable, or not bound to the session | `token-leak` (password or OTP source) |
| `persistence` | access that outlives what the victim can see or revoke | `stale-credential`, `scope-overgrant` |
| `postmessage` | listener or sender without strict origin check | `self-xss`, `oauth-redirect` (token in message) |
| `cors-cred` | credentialed CORS read from an attacker-influenced origin | `subdomain-takeover`, `html-injection` on a trusted subdomain |
| `subdomain-takeover` | dangling in-scope subdomain (prove per policy only) | `cors-cred`, cookie scope, `oauth-redirect` with wildcard |
| `app-trust` | installed app/integration acts with more rights or longer than its installer | `stale-credential`, `scope-overgrant`, `webhook-out` (see hunt-integrations) |
| `secret-public` | live secret in a public repo, CI log, docs or client bundle (report it, never use it) | nothing: it is reported on its own (see hunt-integrations) |
| `file-read` | server-side file or env read (LFI, `file://` in a renderer, `/proc/self/environ`, a served `.env` or source map with secrets) | `secret-read` → forge (#37) |
| `deser-input` | a param or cookie carrying serialized data (`rO0`, `AAEAAAD`, `O:\d+:"`, `!!python/`, `\x80\x04`) | an error/type proof of server-side deserialization (#37) |
| `css-injection` | attacker CSS renders in a victim view but no script runs | an in-app channel to read the leak back (hunt-xss 5b) |
| `crlf` | injected response header via `%0d%0a` (hunt-advanced T8 step 5) | `cache-key`, cookie tossing (hunt-advanced T11), `open-redirect` |

## 2. Chain catalogue (proven shapes)

`GIVES -> NEEDS` pairs that have paid publicly. "Ref" is a public write-up or research paper; where no single canonical report exists the shape is marked *pattern* (seen in many disclosed reports, search hackerone.com/hacktivity for the keywords). Severity is what such chains typically reach, not a promise.

| # | chain (gadgets) | impact | ref |
|---|---|---|---|
| 1 | `open-redirect` + `oauth-redirect` (path/prefix match) | OAuth code/token theft, ATO | Homakov, "How I hacked GitHub again" (5 Lows chained): http://homakov.blogspot.com/2014/02/how-i-hacked-github-again.html |
| 2 | `oauth-redirect` + `response_mode`/state break + `postmessage`/`link-leak` gadget | token theft without a redirect bug ("dirty dancing") | Frans Rosén / Detectify: https://labs.detectify.com/writeups/account-hijacking-using-dirty-dancing-in-sign-in-oauth-flows/ |
| 3 | `self-xss` + `csrf-gap` (login CSRF, logout CSRF) | stored-like XSS on the victim | Jack Whitton, Uber: https://whitton.io/articles/uber-turning-self-xss-into-good-xss/ |
| 4 | `xfh-routing` + `cache-key` | web cache poisoning to every visitor (XSS/redirect) | James Kettle, "Practical Web Cache Poisoning": https://portswigger.net/research/practical-web-cache-poisoning |
| 5 | private response + `cache-key` (path confusion) | web cache deception: victim's private page/token served to attacker | Omer Gil: https://omergil.blogspot.com/2017/02/web-cache-deception-attack.html ; Kettle "Gotta cache 'em all": https://portswigger.net/research/gotta-cache-em-all |
| 6 | `xfh-routing` + reset/invite mail link | password-reset poisoning, token to attacker host (prove with own marker host only, no OOB) | PortSwigger: https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning |
| 7 | `html-injection` + CSP without script but open `img-src`/`form-action` + token after injection point | dangling-markup token/CSRF theft | PortSwigger: https://portswigger.net/web-security/cross-site-scripting/dangling-markup ; Kettle "Evading CSP with DOM-based dangling markup": https://portswigger.net/research/evading-csp-with-dom-based-dangling-markup |
| 8 | `padding-oracle` + `encrypt-oracle` or IV control | decrypt and forge tokens/cookies | Rizzo & Duong, "Practical Padding Oracle Attacks" (WOOT '10): https://www.usenix.org/legacy/event/woot10/tech/full_papers/Rizzo.pdf |
| 9 | `id-leak` + IDOR blocked only by unguessable ID | cross-tenant read/write | *pattern* ("IDOR" + "uuid leak"); e.g. an id from a list endpoint feeding an export |
| 10 | `stale-credential` + `export-unauth` / any read | ex-member keeps exfiltrating after offboarding | *pattern* ("after removal", "revoked user still"); see hunt-identity-tenancy |
| 11 | `invite-trust` + email change before acceptance | ATO / joining a tenant as someone else | *pattern* ("invitation link email change", "invite token not bound") |
| 12 | `email-trust` (mutable email claim, multi-tenant IdP) + `idp-trust` | nOAuth: log in as any user via Entra email claim | Descope, nOAuth: https://www.descope.com/blog/post/noauth |
| 13 | `email-trust` + no verification at signup + later social/SSO login | pre-account hijacking | Sudhodanan & Paverd (MSRC), "Pre-hijacked accounts" USENIX Sec '22: https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan |
| 14 | `email-trust` (support mailbox creates tickets) + "verify via email" at a third service | join the company's Slack/Yammer/SSO via helpdesk address ("Ticket Trick") | Inti De Ceukelaire: https://medium.com/intigriti/how-i-hacked-hundreds-of-companies-through-their-helpdesk-b7680ddc2d4c |
| 15 | `mass-assign` (array where string expected) + reset mail | reset token sent to attacker address too, ATO | GitLab CVE-2023-7028: https://about.gitlab.com/releases/2024/01/11/critical-security-release-gitlab-16-7-2-released/ |
| 16 | `mass-assign` (owner/key field) + any write | write to foreign resource | GitHub public-key mass assignment, 2012: https://github.blog/news-insights/the-library/public-key-security-vulnerability-and-mitigation/ |
| 17 | `subdomain-takeover` + SSO session cookie scoped to parent domain | SSO session theft | Arne Swinnen, Uber: https://www.arneswinnen.net/2017/06/authentication-bypass-on-ubers-sso-via-subdomain-takeover/ |
| 18 | `subdomain-takeover` + `cors-cred` (`*.target.com` trusted) | credentialed cross-origin data theft | *pattern*; can-i-take-over-xyz: https://github.com/EdOverflow/can-i-take-over-xyz |
| 19 | `webhook-out` + `ssrf-read` (webhook stores response body) + `open-redirect` | internal read (only where internal SSRF is in policy) | Kettle "Cracking the lens": https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface |
| 20 | `ssrf-blind` + metadata / internal admin | cloud credential read, RCE | Shopify Exchange, H1 #341876: https://hackerone.com/reports/341876 |
| 21 | `idp-trust` (multi-tenant app, no tenant check) + `enumeration` | admin access to internal app as any Entra user | Wiz "BingBang": https://www.wiz.io/blog/azure-active-directory-bing-misconfiguration |
| 22 | `token-leak` (SAMLResponse in logs/redirect) + `idp-trust` (ACS without Recipient/InResponseTo) | session replay as the victim | *pattern* |
| 23 | `postmessage` (wildcard target origin) + token in message | token theft from an iframe/popup | Rosén #2 above; *pattern* "postMessage token leak" |
| 24 | `csrf-gap` on OAuth connect / account link | attacker identity linked to victim account | *pattern* ("OAuth CSRF missing state account linking") |
| 25 | `cors-cred` (null or regex origin) + sensitive JSON | cross-origin data theft | PortSwigger CORS research: https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties |
| 26 | `link-leak` (Referer to third party) + `export-unauth` / reset link | data or ATO via leaked capability URL | *pattern* ("password reset token referer leak") |
| 27 | `secret-read` (low role reads webhook/integration signing secret) + receiver trusting signature | forged events into the integration | *pattern*; see hunt-integrations |
| 28 | `scope-overgrant` (low role mints/approves broad token) + `stale-credential` | persistent admin-level API access after demotion | *pattern* |
| 29 | `app-trust` (OAuth app tokens, third-party integrator) + mass data API | org-wide data theft via a trusted app's token | GitHub, stolen Heroku/Travis OAuth tokens (2022): https://github.blog/news-insights/company-news/security-alert-stolen-oauth-user-tokens/ ; GTIG Salesloft Drift (2025): https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift |
| 30 | `role-escalation` via `invite-trust` (inviter role not checked against invited role) | low role creates admins | *pattern* ("invite with higher role") |
| 31 | `enumeration` (email -> tenant/SSO) + `invite-trust`/`idp-trust` | targeted takeover of tenants with weak SSO setup | *pattern* |
| 32 | `html-injection` in email templates + `email-trust` | phishing from the vendor's own domain (usually Low; Medium+ only with token content) | *pattern* ("HTML injection in email") |
| 33 | `file-write` (same-origin upload of HTML/SVG) + `cache-key` or `csrf-gap` | stored XSS on the app origin | *pattern* ("SVG upload XSS"); step list below |
| 34 | `mfa-weak` (factor not bound to account) + `token-leak` (password) | MFA bypass for another account | *pattern*; see hunt-mfa-bypass |
| 35 | `stale-credential` (webhook/bot keeps posting) + `html-injection` in posts | ex-member phishing inside the workspace | *pattern* |
| 36 | CI `pull_request_target` + checkout of PR head | repo token theft (learn the shape, never exploit on vendor repos) | GitHub Security Lab "Preventing pwn requests": https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/ |
| 37 | `file-read` or leaked config → `secret-read` (session/JWT signing secret) → forge | session for any user (Critical) | *pattern* ("LFI to secret key to forged session") |

**#33 upload steps.** For every upload, record where the file is served from (app origin, sandbox domain or CDN), its served Content-Type and Content-Disposition. Upload benign markers, one each, to our own account: an SVG with `<script>console.log('BBX-svg')</script>`; HTML content named `.png`, and a `.html` name sent with an image MIME type; a filename containing `../bbm-marker.txt`; a double extension `x.php.png` (only to read the served type, never to execute anything); a JS file whose served path is under the app origin (service-worker scope test: can `navigator.serviceWorker.register` on the app origin use it?). Hit = script on the app origin (then chain XSS → privileged action on our own account B), a file written outside its folder, or a service worker registered on the app origin. Delete the markers afterwards. Two more checks (precondition: the same upload; one request each; not lab-tested): use the object key or file ID of our own B as A in the upload, commit or download call (control: a random key fails; proof: B's marker file is served or overwritten), and, where the server unpacks or converts the file, upload a small archive with a `../bbm` entry name or a document with an internal XML entity (hunt-injection §5, §6; control: the same file without it). Stop at the marker, never upload a web shell.

**#37 read → forge steps.** Any `file-read` or env leak (`.env`, `settings.py`, `config/secrets.yml`, `/proc/self/environ`, a source map containing `SECRET_KEY`): identify the session or JWT signing secret, then forge a session for **our own account B** only, one request. Report as Critical with that single proof; read nothing else with the secret. `deser-input`: note it as a gadget; proof stops at an error class or type confusion that shows server-side deserialization. RCE payloads only where the policy explicitly asks for RCE proof.

## 3. Procedure (every denial, every primitive)

1. **Tag it.** The moment something is denied in an interesting way, or works but doesn't pay alone, write the line into `notes/primitives.md` with a tag block at the end:
   `date | engagement | endpoint | what it gives | possible chain {gives: id-leak; needs: export-unauth}`
   Pick tags from §1. A denial is a primitive too when it leaks something on the way (an ID in an error, an oracle in status codes, a 302 before the 403).
2. **Query the index.** `tools/gadget-index --program <slug>` lists this program's gadgets, open needs and candidate pairs (A.gives ∩ B.needs). Also `tools/gadget-index --needs <tag>` for what the new gadget could unlock anywhere: it shows chain *shapes* that worked elsewhere, but a chain only counts **inside the same program** (one scope, one report).
3. **Write the missing link as a test.** For each candidate pair, one entry in `work/hypotheses.md`: `CHAIN <A line> + <B line>: missing link = <exact request or condition>; test = <request on own accounts>; kill = <result that ends it>`. If no provider exists yet, the open need becomes a search target for the rest of the session (grep JS, sibling-path sweep from hunt-high §3b, catalogue §2 for which surfaces usually give it). Write it as `NEED-SEARCH <tag> for <primitive>: surfaces checked = ...; result = ...`. "No pairs" is the start of this step, not its result.
3b. **Kill on facts, not on paper.** A pair is dead only after a response, a source line or a doc quote that rules it out (e.g. "ids are UUIDv7 and no endpoint in the authz-diff of 30 routes x 4 identities returns them"). "Probably dup", "probably by design" or "low value" without that evidence leaves the pair open.
3c. **Ask what the victim does next.** Many primitives that look harmless (auto-join without consent, an id leak, a setting an attacker can flip, a stale token) become impact through a *normal* later action of the victim, played by our own account B: B lands in the attacker's org and creates objects there, B's client trusts the flipped setting, B's export picks up the injected object. For each `invite-trust`/`mass-assign`/`low-role-write` primitive, write the victim's next three ordinary actions and test them as B.
4. **Test it on own accounts** with the usual A/B/anon differential and a negative control. A chain is L3 only when every link is proven end to end in one run.
5. **Write back.** Proven: `findings/<id>/` with one validator that runs the whole chain. Dead: mark the pair dead in `hypotheses.md` with the reason, so nobody tests it again.

At session start and **before stopping** on an engagement, run `tools/gadget-index --program <slug>` and walk the candidate pairs and open needs once.

## 4. Chain time-boxing

- **Max 45 minutes per missing link.** Start the clock when the test is written in `hypotheses.md`. When it runs out: log what was tried, mark the pair `parked (time box)`, move on. A link can be reopened only when a new gadget appears that changes the test.
- At most two links unproven at the same time per engagement; finish or park one before opening a third.
- A chain needing victim interaction beyond one click, a non-default setting the program wouldn't call common, or another bug outside scope is not worth the box; note it and stop. A setting that the docs recommend or that a normal admin enables (auto-join, an integration, a role permission the docs suggest) is a precondition, not a killer. Keep the chain, state the precondition, and let it cap severity.
- The hunt-high stop rules still apply on top (90 min without an inconsistency).

## 5. Reporting a chain

- One report per chain, titled by the end impact, steps in chain order, each link with its own request/response pair. Severity follows the demonstrated end state, not the strongest link.
- Say which links are already-known behaviour (documented, by design) and why the combination is not intended.
- Primitives used in a submitted chain get `[used: <finding id>]` appended in `notes/primitives.md`.
