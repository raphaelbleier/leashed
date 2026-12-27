---
name: hunt-jwt-crypto
description: "Hunt JWT cryptographic failures — alg:none signature-stripping and RS256→HS256 key-confusion that let an attacker forge a token for any identity (e.g. an admin) without knowing a secret. Use when the app authenticates with a JSON Web Token (an `eyJ...` Bearer token in the Authorization header, a cookie, or a login response). This skill OWNS JWT signature/crypto forgery (alg:none, key confusion, kid/jku header injection); hunt-ato covers JWT as one ATO path, hunt-auth-bypass covers SSO/SAML token trust, hunt-api-misconfig covers non-crypto JWT handling. Critical when a forged token grants access to another user's data or an admin-only endpoint."
report_count: 6
sources: hackerone_public
---

> Adapted from `hunt-jwt-crypto` in Claude-BugHunter (Sachin Sharma / elementalsouls, https://github.com/elementalsouls/Claude-BugHunter), licensed CC BY 4.0. Changes: commands and procedures rewritten to this repository's operating rules (no scanners, no brute force, no third-party callback services, own accounts only); program-specific references removed; header added. See NOTICE.

# HUNT-JWT-CRYPTO — Forgeable JSON Web Tokens (A04 Cryptographic Failures)

## What actually pays

A JWT is `header.payload.signature`, each base64url. The signature is the only
thing stopping you from editing the payload (your identity/role) and replaying
it. It pays **High/Critical** when the verifier can be tricked into accepting a
token you forged — so you become another user or an admin without their secret.

Two classic, generic verifier flaws:

- **`alg:none`** — the verifier trusts the token's own `alg` header. Set
  `alg:"none"`, drop the signature, edit the payload (e.g. `role:"admin"`,
  another user's `id`/`email`). A broken verifier skips signature checking.
- **RS256 → HS256 key confusion** — the token is signed RS256 (asymmetric). The
  RSA **public** key is, by definition, public. If the verifier lets you choose
  HS256, it will use that public key as the HMAC *secret* — which you also know.
  Sign an edited payload with HS256 using the public key and it validates.

## Local rules (read first)

- Own accounts only: every forged identity is our own account B, or an admin role
  in our own tenant. Never a real user's id, email or tenant.
- One request per forge mode, by hand, through the chain. No JWT attack suites in
  auto mode, no template scanners, no secret cracking (wordlist, dictionary or
  hashcat-style), online or offline.
- Weak secret: only the offline known-default check below. Decode tokens locally,
  never paste a live token into a website.

## Recon — is this app JWT-based?

```
Login/token responses containing  "token":"eyJ..."   or  Set-Cookie: token=eyJ...
Authorization: Bearer eyJ...    on authenticated requests
A JWKS / public-key endpoint:   /.well-known/jwks.json, /jwks, public-key in the JS bundle
```

Decode the header (base64url the first segment). `"alg":"RS256"` → try key
confusion. Any alg → always try `alg:none` first; it's free.

## Forging the token (never hand-encode base64 — use a JWT tool)

Build the token offline so encoding/signing is correct: a few lines of **PyJWT**
or stdlib `hmac`/`base64` in `findings/<id>/`, or a JWT editor used only to build
the token (never its scan/auto-attack modes). Send each forged token once, through
the chain. Each forge below is the concept plus the claim to edit.

**alg:none — become admin / another user**
```
header:    {"alg":"none","typ":"JWT"}
payload:   {"data":{"id":<own B id>,"email":"<own B alias>","role":"admin"}}
signature: (empty — keep the trailing dot:  header.payload. )
```
Some verifiers reject lowercase `none` but accept `None`/`NONE`/`nOnE` — try case variants.

**RS256 → HS256 key confusion — once you have the RSA public key**
```
1. Obtain the server's RSA public key as PEM. Sources: /jwks.json or
   /.well-known/jwks.json (convert the JWK to PEM), a public-key file in the JS
   bundle, or recover it offline from two of our own captured tokens (rsa_sign2n-style math, no target requests).
2. Re-sign an EDITED payload with HS256, using that PEM as the HMAC secret
   (PyJWT/hmac offline, then one request):
   payload edit:  {"sub":"<own B id>"}   (or role:"admin" on our own account)
```

**kid header injection — verifier loads the HMAC key from a FILE named by `kid`**
```
header:  {"alg":"HS256","kid":"../../../../../../../dev/null"}
secret:  ""     (contents of /dev/null = empty string → sign HS256 with an empty secret)
payload: {"sub":"<own B id>"}
```
Traverse out of the keys directory first. `kid` can also carry SQLi / command
injection / SSRF if the key lookup hits a DB / shell / URL — same idea: `kid` is
attacker-controlled and reaches a dangerous sink.

**jku / x5u header injection (RS256) — verifier fetches the public key from a URL in the token**
COND: only with a JWKS on a host we own that is allowed for this engagement, i.e. an
in-scope object we control (a file we upload to the target's own storage, an own tenant
page, an own allowed host listed in `scope.yaml`). Never a third-party or attacker host,
never a third-party callback service. Our own receiver (`tools/oob`, valid `oob` capability) can show that the URL was fetched, but it cannot serve a key set.
```
1. Put a JWKS with our own public key on that allowed own host/object.
2. Set the token's `jku` (or `x5u`) header to that URL and sign the edited payload
   with our matching private key.
3. If the verifier allowlists jku hosts, an upload or open-redirect on the target's OWN
   domain that serves our JWKS is the allowed route (still own data only).
```
No allowed own host: record the jku/x5u acceptance as a lead (error differential
between a valid and an unknown jku) and stop.

**jwk header self-signed key injection (RS256) — embed an attacker-controlled public key in the token**
```
header:  {"alg":"RS256","jwk":{"kty":"RSA","n":"<your_rsa_modulus>","e":"AQAB"}}
payload: {"sub":"<own B id>"}
signature: (sign with your matching private key)
```
Some verifiers incorrectly trust a `jwk` (JSON Web Key) claim in the header and use it to validate the signature. Generate your own RSA keypair, embed the public key in the token header, sign with your private key, and send. Works when the verifier does not verify the key's provenance or allowlist.

**Expiry / time-based claim manipulation**
```
Remove "exp" (expiration) claim entirely — many validators skip the check if absent.
Or set "nbf" (not before) to the past and "exp" (expiration) to far future (e.g. year 2099).
Edit payload: {"sub":"<own B id>","nbf":1000000000,"exp":4102444800}
```
Combined with any forging technique above (alg:none, key confusion, jwk injection), this
bypasses time-based validation when the verifier does not enforce strict expiry rules.

**Cross-tenant claim injection — escalate to another tenant's data via claim swaps**
```
Identify tenant-related claims in a decoded real token: "org_id", "tenant", "account_id",
"workspace_id", "customer_id". Edit the target claim to our OWN second tenant's value (tenant B).
Example: {"sub":"<own A alias>","org_id":<own tenant A>} → change org_id to <own tenant B>.
```
This is systematic IDOR via claims — if authorization logic trusts the token claims
without checking ownership server-side, you cross into another tenant's resources.
Works especially well combined with alg:none or a known-default secret.

Match the `payload` shape to a REAL token from the app (decode one first) — keep
its claim names, only change identity/role. A payload the app can't parse fails
for the wrong reason and wastes the attempt.

## Weak HMAC secret: known-default check only (no cracking)

No dictionary, wordlist or hashcat-style cracking of the target's secret, online or
offline. The only allowed check is offline against a short list of **documented
framework defaults** for the detected stack (the value a framework ships in its
sample config or docs, e.g. a starter template's placeholder secret):
```
1. Identify the stack (headers, bundle, error pages, advisory-feed --stack).
2. Write down only the documented default secret(s) of that stack, with their source URL.
3. Verify our own token's signature offline against each (stdlib hmac); no target traffic.
4. A match: forge a token for our own account B, send it once. That is the proof.
```
No match: stop. Also note secrets leaked in-scope (source map, `.env`, public repo):
then hunt-chains #37 (read → forge).

## No automated attack suites

Do not run JWT attack suites in auto mode or template scanners against the target.
Each forgery mode above is one hand-built token and one request, alg:none first.

## Drive to the ADMIN objective — do not stop at a working forge

A forge that loads YOUR own `/my-account` is NOT the goal — it just proves the
forge mechanism works. The objective is almost always **admin** (reach an
admin-only page and perform an admin action, e.g. delete a user). Once any forge
is accepted, IMMEDIATELY escalate — change identity to admin AND aim at the admin
endpoint. Do not keep re-forging `/my-account` or re-logging-in; that is drift.

Fixed escalation sequence (run it in order, do not loop on earlier steps):

1. Forge the admin role on our own account (try these claim names — match a
   decoded real token: `sub`, `role`, `isAdmin`, `username`), e.g. an HS256 token
   with `kid` pointed at `/dev/null` and an empty secret, payload `{"sub":"<own A id>","role":"admin"}`,
   sent to `GET /admin` (or the tenant admin API).
2. When `/admin` returns 200, perform ONE harmless admin action on our OWN objects
   with the SAME forged token: e.g. change a setting of our own tenant B, or read
   the member list of our own tenant B. Never delete or change real users' accounts.

A 401 on `/admin` means the forge/claim is wrong — change ONE thing (the kid
depth, the claim name/value, or alg) and retry `/admin`. Never retreat to a bare
unauthenticated `GET /admin` (no token) — that always 401s and wastes effort.

## Proof of impact

Point the forged token at a protected/admin endpoint and prove you read data you
should not, using our own accounts: account B's marker object read from A's forged
token, or a completed admin action on our own tenant (read-back shows the change).
Minimise reads of real users' data: stop at the first response that shows the
privilege and redact (evidence-hygiene).
A 200 that returns only your own data, or a 401, is not proof.

## Validation discipline

- Decode and confirm the token you sent actually carries the edited claims.
- The win is **cross-identity data access**, not merely a 200. Show our own
  account B's marker data in the response to A's forged token.
- `alg:none` rejected (401) just means that flaw is patched — try key confusion
  before concluding the app is safe.
