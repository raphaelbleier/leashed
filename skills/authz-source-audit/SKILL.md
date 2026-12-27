---
name: authz-source-audit
description: Control-driven authorization audit of source code (open-core, self-hostable or leaked-by-design SDK/server code, recovered source maps) - enumerate the app's controls (who may do what), map every route/resolver/RPC/job to the check it actually runs, diff siblings that should share a check, and output a matrix of suspect routes to verify live with A/B/anon. Use when an in-scope product has readable server source, after tools/advisory-feed or a changelog names an authz fix, when jswatch recovered source maps with route/permission logic, and for hunt-high section 1b (open-source shortcut). Offline only; findings come from live verification.
sources: 3stoneBrother/code-audit (control-modeling track), cujanovic/llm-sast-scanner (privilege_escalation/idor lenses, convergence loop), trailofbits/skills (variant-analysis), arXiv 2606.21071
---

# Authz source audit (control-driven)

Rule tools find injections (source -> sink). They miss authz bugs because the bug is an
**absent** check: "this handler loads object X but never asks whether the session may touch X".
That is an inference about intent, so do it by modelling the controls first and then checking
each entry point against the model:

    missing-control bug = sensitive operation - control it should have

Offline only: clone into `${LEASHED_DATA:-./data}/src/<slug>-<repo>/`, read, never build or
run the target's code on the host. Output is a ranked list of **hypotheses**; nothing is a
finding until hunt-high's live A/B/anon test with a positive and a negative control proves it.

## 0. Pin the version

Find the version the in-scope deployment runs (footer, `/version`, JS bundle banner, API
header, release date vs. changelog). Check out that tag. Note it in `work/source-audit.md`.
If the SaaS runs ahead of the open repo, audit HEAD and say so.

## 1. Enumerate the controls (the model)

Before reading a single handler, write the authorization model the app *intends*, from its
own code and docs:

- **Subjects:** roles (org owner/admin/member/viewer/guest, project roles, API key scopes,
  service/integration tokens, share links, anonymous).
- **Objects:** every resource type with an owner/tenant field (`org_id`, `workspace_id`,
  `project_id`, `owner_id`, `team_id`); note which are nested (comment -> issue -> project).
- **Actions:** read, list, create, update, delete, plus the special ones (export, share,
  invite, transfer, change role, rotate key, impersonate, billing, run job, AI tool call).
- **Control primitives:** the concrete code that enforces them. List each by name with
  file:line: auth middleware, policy classes, `can?/authorize/Gate/has_perm/@PreAuthorize/
  @UseGuards/requireRole/ability.can`, tenant-scoped query helpers (`current_org.projects`,
  `get_queryset` filtered by user, `where(org_id: ...)`, row-level security policies),
  decorators, GraphQL directives/field guards, RPC interceptors.
- **Where checks live:** router level, controller base class, per handler, service layer,
  data layer (RLS/default scopes). Mixed layers are where gaps hide.

Write this as a table: `role x object x action -> allowed? -> enforcing primitive`.
Sources of intent: permission docs, role-matrix UI strings, seed/fixture files, the project's
own authz tests (they encode intended behaviour), policy files, OpenAPI `security` blocks.

## 2. Enumerate entry points

Every place a request can enter, not only REST routes:

- Route tables (Rails `routes.rb`, Django `urlpatterns`/DRF routers, Laravel `Route::`,
  Express/Koa `router.*`, Nest controllers, FastAPI routers incl. `include_router` without
  dependencies, Go `r.Group/Handle`, Spring mappings, ASP.NET attributes).
- GraphQL Query/Mutation/Subscription resolvers and nested field resolvers that load objects.
- WebSocket/Socket.IO/ActionCable message handlers (auth often only on upgrade).
- RPC/tRPC/gRPC methods and JSON-RPC dispatch tables; MCP tool handlers.
- Background jobs, imports, webhooks, email-in handlers, export generators reachable from a
  user action (they often run as system with the caller's ids).
- Second front doors: `/v1` vs `/v2`, internal vs public API, mobile/legacy controllers,
  admin namespaces, bulk endpoints, `?format=csv|pdf` variants.
- Deployment config checked into the repo counts as code: reverse proxy/ingress rules, trust-proxy
  settings, forwarded-header handling, path rewrites, CORS config. A directive that lets a client
  set a value the app treats as trusted (`X-Forwarded-For`, `X-Forwarded-Host`, `X-User-Id`
  from an auth proxy, an internal path the ingress forwards) is a suspect; live test = one
  request with that header or path.

Cross-check against live traffic: `tools/proxylog2openapi --engagement <slug>` gives the
endpoints the real deployment serves; entry points in source but absent from traffic are
prime candidates (dormant or other-client routes).

## 3. Map each entry point to its check

One row per entry point (action-level, not file-level):

| entry point | action | object loaded (how) | authn | authz primitive | tenant/owner scoping of the load | notes |

Rules while filling it:
- Follow the call into the service/data layer until the object is loaded; record the exact
  query. `Model.find(params[:id])` then `authorize @obj` is fine; `Model.find(id)` with only
  `authenticate_user!` is not.
- A check that runs **after** the side effect, inside a `redirect` that does not return, in a
  `rescue`/`except` that swallows it, or only when a feature flag/env var is on, is no check.
- Client-supplied role/tenant/owner values that reach the predicate (`params[:org_id]`,
  `X-Org-Id`, body `role`) are a finding candidate even when a server check also exists
  (OR-ed predicate, mass assignment of tenancy fields).
- Nested objects: verify the child is checked against the parent the URL names
  (`/projects/A/issues/<issue of B>`). Parent check alone = classic IDOR.
- Check the read model and the write model separately; they often use different helpers.
- At every outbound call (DB query, HTTP client, queue publish, cache key) audit **all** its
  arguments, not just the one you traced. A tenant/user/account value that was validated and
  is then substituted, dropped, defaulted or turned into a wildcard (`*`, `all`, `-1`, `~`)
  before the call is a suspect, often cross-tenant.
- A value written by one request and read by another (DB field, cache, job payload) continues
  at every reader; trace each one (second-order, `hunt-advanced` T3).
- Clearing needs completeness: a sink is clean only when every call site is checked, a field is
  server-controlled only when every writer is. Each rejected row cites the file:line of the
  defence that kills it; a comment or a name ("internal", "sanitised upstream") kills nothing.

## 4. Diff siblings

Group rows that should share one control and diff them. The signal is inconsistency:

- Same resource, different verbs: `show` scoped, `update/destroy/export` not.
- Same action, different transports: REST checked, GraphQL/WS/RPC/mobile not.
- Same handler family, one member missing the helper all others call (count callers of the
  helper; list handlers in the same controller/base class that don't call it).
- List vs detail vs bulk vs search vs export of the same object type.
- Old vs new version of the endpoint; feature-flagged new code paths.
- Lifecycle states: archived/removed/revoked/pending objects or members.
- Sanitizer vs sink context: a sanitizer built for one context (HTML-escape, SQL quote,
  path normalise) applied to a value that lands in another (an attribute, a URL, a
  JS string, a shell arg, a header). List each sanitizer with the sinks its output reaches.
- Fix diffs (`tools/advisory-feed`, `differential-review`): the patched handler vs its
  unpatched siblings (`variant-analysis`). Encode the missing guard as an Opengrep/Semgrep rule
  (see `semgrep-rule-creator`) and run it over the whole repo.

**Tie suspects to live routes.** Run the same diff over source recovered from source maps, and join each row to a route and parameter seen in traffic (`tools/access-gaps`). Test first the handlers that lack the guard most of their file has and take a known ID parameter. A suspect needs one confirm line: route, method, parameter, class, `file:line`, login.

## 5. Converge

Repeat steps 3-4 until a pass adds no new row or suspect (llm-sast-scanner convergence idea),
and track coverage: entry points mapped / total. Large repos: split by module or by lens
(object-level, function-level, tenancy, tokens/keys) across subagents, each writing rows to
its own file; merge, then run the sibling diff on the merged table. Record what was not
covered.

## 6. Output: suspect matrix

Write `engagements/<slug>/work/source-audit.md`:

1. Version audited, repo + commit, coverage numbers, what was skipped.
2. The control model table (step 1).
3. **Suspect matrix**, ranked by impact x confidence:

| # | entry point (method path / resolver) | file:line | suspected gap (missing control) | sibling that has it | attacker identity | victim object | live test (exact request, identities, expected vs bug result) | crown jewel? |

4. Rejected rows with the reason (scoped load found, policy at router level, ...), so the
   next session does not redo them.

Then hand each suspect to the live process: add it to `work/hypotheses.md` at proof level L1
(source-only), test per hunt-high §2-3 with `tools/authz-diff --spec` or `caido_send_request`
(positive control as owner first, writes before reads, negative control), and log every
inconclusive primitive in `notes/primitives.md` with `{gives; needs}` tags.

## Pitfalls

- Reading only controllers: half the real checks (and gaps) are in services, scopes, RLS.
- Trusting decorator names: confirm what `@auth`/`@login_required` actually enforce;
  authenticated is not authorized.
- Treating a source suspect as a finding. SaaS deployments add gateways, flags and patches;
  only the live result counts, on our own accounts and objects.
- Pasting target code or secrets into external services: the audit stays local.
