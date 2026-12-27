---
name: hunt-integrations
description: Integration supply chain inside a program's scope - third-party trust the vendor builds into its own product. OAuth apps, marketplace apps and app directories (low role installs an app that gets admin scopes, app tokens surviving uninstall or installer removal, app impersonating the vendor), webhooks and connectors as confused deputies, the vendor's SDKs/CLI/mobile clients trusting server data, leaked secrets in the vendor's public GitHub repos, CI configs and docs (report, never use), abandoned in-scope subdomains. Hard limits - no package publishing, no dependency confusion, no PRs/pushes to vendor repos as an exploit, no third-party compromise, at most one read-only validity check of a found secret where the program allows it. Use when a target has an app marketplace, OAuth app registration, integrations/connectors, webhooks, public SDKs/CLI, a public GitHub org, or wildcard DNS in scope.
---

# Hunt integrations (supply chain, inside scope)

"Supply chain" here means the trust the program's own product extends to apps, integrations, clients and code around it, tested **only on assets the program lists in scope, with our own accounts and our own apps**. It does not mean attacking the vendor's suppliers, package registries or users of their SDKs.

Chain tags (see hunt-chains): `app-trust`, `scope-overgrant`, `stale-credential`, `webhook-out`, `secret-read`, `secret-public`, `subdomain-takeover`, `token-leak`.

## HARD LIMITS (no exceptions, no "just to prove it")

1. **Never publish anything to a public registry** (npm, PyPI, RubyGems, Maven, NuGet, Docker Hub, crates, Go proxy, VS Code/JetBrains marketplaces, browser extension stores). No dependency-confusion uploads, no typosquat or namespace squatting, not even "empty" placeholder packages. An unclaimed internal package name is reported as a finding with the evidence (manifest, lockfile, bundle) and nothing is registered.
2. **Never push to, open PRs/issues against, or comment on vendor repos as an exploit.** No `pull_request_target` / workflow-injection PRs, no poisoned forks, no malicious issue titles to trigger bots. Reading public repos, workflows and logs is fine.
3. **Never compromise a third party.** Their own SaaS, CI provider, IdP, CDN or a customer of the vendor is out unless the program lists it in scope; even then, own tenants only.
4. **Found secrets:** never use them beyond a single read-only validity check, and only if the program's policy allows or asks for it (e.g. a `whoami`/`token info` endpoint that returns the owning identity, no data access, no writes, no enumeration). If the policy is silent or forbids it: no check at all, report the leak with location and commit. Never store the secret value in notes; redact per evidence-hygiene (first/last 4 chars).
5. **Subdomain takeover:** only on hosts the program lists in scope (wildcard counts only if the policy says so), and only if the policy allows takeover proofs. Proof = claim the resource, serve one static marker file at a random path, no cookies/JS/forms, no indexing, release immediately after the report is triaged. If the policy forbids claiming, report the dangling record (DNS + provider error page) without claiming.
6. Marketplace apps we build stay **private/unlisted**, installed only into our own test orgs. Never submit an app for public listing, never publish an app that other customers could install.
7. All target traffic through the chain (docs/operating-rules.md). Public GitHub, docs and package-registry *reading* are research, not target traffic.

## 1. OAuth apps, marketplace apps, app directory

Build or register our own app in tenant A (free/dev tier), install it in A and B with different roles.

- **Install by a low role:** can a member/viewer install or authorize an app that receives org-admin or org-wide scopes? Compare the scopes the consent screen shows with the scopes the issued token actually has (`token info`, try an admin-only call).
- **Scope upgrade without reconsent:** change the app's requested scopes after install; does the existing installation silently get them? Refresh-token exchange with a broader `scope` parameter?
- **Token lifecycle:** after uninstall, after the installing user is removed or demoted, after the app is deleted, after org SSO enforcement: do access/refresh tokens, webhooks, bot users and app-created API keys keep working? (`stale-credential` + `app-trust`)
- **Cross-tenant installation:** does an installation id or app token from tenant A work against B's objects (installation id in path, tenant from token vs body)?
- **App impersonation of the vendor:** can a third-party app pick a name, avatar, verified badge, sender address or domain that renders as the vendor itself in-product (consent screen, notifications, emails from the vendor's domain)? Only shown to our own accounts.
- **Client secret handling:** low role reads app client secret / signing secret / installation key in settings or API (`secret-read`); app secret rotation leaves the old secret valid.
- **Redirect URI of first-party apps:** the vendor's own OAuth clients (mobile, CLI, desktop, MCP) often have loose `redirect_uri` rules (localhost ports, custom schemes) -> hunt-oauth.

## 2. Webhooks and connectors as confused deputies

The integration acts with the vendor's or the installer's identity. Ask: whose rights does it use when it runs, and who controls its inputs?

- Webhook/connector **created by a member keeps firing after removal** (posts as a deactivated user, syncs data to the ex-member's endpoint).
- **Connector reads with the installer's rights, writes where the triggerer points:** a low role triggers a sync/export that runs as admin (Zapier-style automations, "run as owner" flows, scheduled jobs).
- **Signature secrets:** readable by low roles, shared across tenants, static, or not checked on the inbound side (forge inbound events into our own tenant B from tenant A's secret).
- **Outbound fetches** (webhook test, import from URL, link preview, OAuth custom provider URLs): response stored or reflected -> `ssrf-read`. Internal targets only where the program allows SSRF testing; never third-party callback services; our own receiver (`tools/oob`, docs/oob.md), and only when the engagement's `oob` capability is valid.
- **Inbound email/chat-to-ticket bridges:** `email-trust` (Ticket Trick shape, hunt-chains #14), always on our own tenant mailbox.

## 3. Vendor SDKs, CLI, mobile and desktop clients

Offline analysis only: public source, APK from public mirrors into `${LEASHED_DATA:-./data}/apk/`, `tools/apk-endpoints`.

- **Client trusts server data:** auto-update URLs, plugin/extension manifests, deep links, `postMessage` from embedded webviews, redirects the CLI follows with credentials, server-provided URLs opened with the auth header attached (token sent to an attacker-controlled host stored in our own tenant's settings).
- **Second-client authz:** endpoints only the SDK/CLI/mobile app calls (older API versions, batch, sync) often skip checks the web UI path has (hunt-high §1c).
- **Hardcoded credentials** in clients: report as `secret-public` with location; validity check only per limit 4.
- Exploits that would need a victim to install something are out; report only what reaches the vendor's in-scope service.

## 4. Public GitHub, CI, docs (read-only research)

- **Secrets:** search the vendor's public orgs (code, commit history, gists of org members only if the program counts them) for keys that belong to in-scope assets: `<vendor>_api_key`, `sk_live`, `AKIA`, Slack/xox, private keys, `.env`, terraform state, Postman collections. Docs and example repos with "live" keys. Client bundles with server-side keys (`tools/jswatch`).
- **CI configs:** `pull_request_target` with head checkout, `workflow_run` artifact trust, secrets echoed to public logs, self-hosted runners on public repos, long-lived cloud keys in workflow env. Report the configuration with a reading of the workflow file and, if public, the log line. Never trigger it (limit 2).
- **Current GitHub defaults** (a risky workflow file alone no longer proves anything):
  - Since 2026-12-02 `pull_request_target` is blocked by default in public repositories unless an Actions policy allows it, and since 2025-12-08 the workflow is always read from the default branch. Claim it only with an observed run after that date, or for a trigger the default does not block.
  - `actions/checkout` v7 refuses fork pull-request code under `pull_request_target` and `workflow_run`, backported to supported majors on 2026-07-20. Check the pin: a SHA or minor-version pin stays on the old behaviour.
  - Since 2026-06-26 untrusted triggers get a read-only default-branch cache unless a write `cache-mode` is declared, so cache poisoning needs that line.
  - Still worth reading: `issue_comment` followed by `gh pr checkout` or `git fetch`, artifacts trusted by a `workflow_run` job, old action pins, an explicit policy allow.
  - Offline linters (for example zizmor without a token) find candidates. Precondition: the repository is listed by the program. Proof: the file plus a public run log. Control: the same job on a normal pull request shows no secret or write token. Stop at reading. Source: https://github.blog/changelog/
- **Internal package names** referenced in public manifests, lockfiles or source maps that are unclaimed on the public registry: report as dependency-confusion exposure with the evidence. Never register the name (limit 1).
- **Which program owns it:** a leak only counts if the program lists the repo/org or the secret unlocks an in-scope asset. Check `rules-current.md` for "leaked credentials" policy wording (many programs pay only for valid, in-scope secrets; some exclude GitHub leaks entirely).

## 5. Abandoned in-scope subdomains

- Sources: `scope.yaml` wildcards, certificate transparency (crt.sh reading is research), the vendor's docs and old blog posts, JS bundles referencing retired hosts.
- Triage by CNAME and provider error page before claiming (re-check the list, providers change): usually claimable are S3, Elastic Beanstalk, Bitbucket and several small SaaS hosts; usually not are CloudFront, ELB, Fastly, Firebase, Fly.io. GitHub Pages is blocked where the owner verified the domain.
- Dangling CNAME/NS to a claimable provider (fingerprints: https://github.com/EdOverflow/can-i-take-over-xyz). Proof per limit 5.
- Raise impact through chains, not through the takeover itself: parent-domain cookies, `*.vendor.com` in CORS allowlists, OAuth `redirect_uri` wildcards, CSP `script-src`, postMessage origin allowlists (hunt-chains #17, #18).

### Storage the app itself references

- **Precondition:** a bucket, blob or GCS URL appears in the app's own responses or bundles and `scope.yaml` covers that host. No name guessing.
- **Test:** one anonymous list request; for signed URLs of our own objects, check expiry, then use A's signature on B's object key once, and as B after access was removed.
- **Proof:** the listing shows objects, or the other key is served. **Control:** an unsigned request for the same object is denied.
- **Stop:** at the listing header or one marker object of our own B. Never download other objects. Rule fit OK when the host is in scope. Not lab-tested.

## 6. Recording

- Every integration primitive goes into `notes/primitives.md` with a `{gives: ...; needs: ...}` block (`app-trust`, `stale-credential`, `secret-read`, `secret-public`, ...).
- Leaked secrets: the line names location and secret type, never the value.
- Run `tools/gadget-index --program <slug>` afterwards: an app token that outlives uninstall (`stale-credential`) plus any export or read (`export-unauth`) is the typical paying chain.
