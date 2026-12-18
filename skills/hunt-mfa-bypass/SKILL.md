---
name: hunt-mfa-bypass
description: "Hunt MFA / 2FA bypass — 7 distinct patterns. (1) MFA not enforced on sensitive endpoints (password change, email change accept without MFA challenge), (2) MFA-step skip via direct navigation to post-login URL, (3) MFA-token replay (same code accepted twice), (4) missing OTP rate limit/lockout or a prefix-validation oracle, proven with our own known code in a few requests (never guessing codes), (5) race condition on OTP validation, (6) recovery-code dump via /api/me, (7) backup factor downgrade (SMS factor with no rate limit). Plus the chain: cookie theft + no step-up = ATO without MFA challenge. Also passkey/WebAuthn binding tests. Detection: trace auth flow in Burp, find every state transition, check if MFA is middleware-gated vs per-endpoint, check OTP entropy and rate limit on OTP-validate. Validate: attacker session reaching post-MFA state. Use when hunting auth bypass, MFA flows, chaining primitives toward ATO."
sources: hackerone_public, cve_database, nist_800_63b, public_research
report_count: 5
---

> Adapted from `hunt-mfa-bypass` in Claude-BugHunter (Sachin Sharma / elementalsouls, https://github.com/elementalsouls/Claude-BugHunter), licensed CC BY 4.0. Changes: commands and procedures rewritten to this repository's operating rules (no scanners, no brute force, no out-of-band callback services, own accounts only); program-specific references removed; header added. See NOTICE.

## Autonomous Testing Priority

**Workflow bypasses only. Never brute-force or guess codes (docs/operating-rules.md: no brute force); rate-limit absence is measured on our own account and reported only where the program accepts it.**

**Pattern 1 — Skip the MFA step entirely (most automatable):**
1. Login with valid credentials → receive a "pre-MFA" session state
2. Without completing MFA, directly access a protected resource (`/dashboard`, `/api/me`, `/account/profile`)
3. If the response returns user data → MFA is enforced only in the UI, not server-side = Critical

**Pattern 2 — OTP replay (reuse a consumed code):**
1. Complete a valid MFA flow to get a working OTP
2. Log out, log in again with the same credentials
3. Submit the same OTP again
4. If accepted → OTP is not invalidated after use

**Pattern 3 — Submit obviously wrong OTP, observe response:**
Try submitting `000000` or `123456`. If the response is 200 or returns a session token, OTP validation is broken or client-side only.

**Pattern 4 — Partial / incremental validation (prefix oracle), proven without guessing:**
We own the account, so we know the real code (own inbox, `tools/sms-latest`, own TOTP seed). Test whether the server validates the OTP **prefix-by-prefix** instead of all-or-nothing:
1. Send the correct first 1–3 digits of our own current code, then the same length with one digit wrong — for a POST verify endpoint the code goes in the **request body**, not the URL query string, or the server reads an empty value.
2. If the correct prefix gives a DIFFERENT response than the wrong one (a success/flag, a distinct message, or a different length/timing), repeated once each, the validator leaks correctness one chunk at a time. If a correct prefix alone grants success, that is a direct bypass.
3. Stop there (4 requests). Do not walk the code digit by digit; the report computes the collapse (10^6 → ≤60 guesses for 6 digits) instead of demonstrating it.
**Stay in ONE session:** re-authenticating regenerates the OTP; send both prefixes in one established MFA session.

**On full brute force:** never. Measure the documented limit with at most limit+2 wrong codes on our own account; report a missing limit only where the program accepts it, with the computed guess space at the measured rate.

**Proof:** A session token or protected resource data in the response without completing MFA confirms the bypass.

---

## 19. MFA / 2FA BYPASS
> Growing bug class — 7 distinct patterns. Pays High/Critical when it enables ATO without prior session.

### Pattern 1: No Rate Limit on OTP
```
# No ffuf/wordlist/sequence runs. On our own account:
# 1. Read the documented OTP lockout/rate policy (docs-grab).
# 2. Send at most limit+2 wrong codes at the enforcer's rate, then our correct code once.
# 3. Accepted after limit+2 failures = no lockout. One extra request with
#    X-Forwarded-For: 203.0.113.7 after the limit tests header trust (hunt-business-logic).
# Report only where the program accepts it; impact = computed guess space, not a demo.
```

### Pattern 2: OTP Not Invalidated After Use
```
1. Login → receive OTP "123456" → enter it → success
2. Logout → login again with same credentials
3. Try OTP "123456" again
4. If accepted → OTP never invalidated = ATO (attacker sniffs OTP once, reuses forever)
```

### Pattern 3: Response Manipulation
```
1. Enter wrong OTP → capture response in Burp
2. Change {"success":false} → {"success":true} (or 401 → 200)
3. Forward → if app proceeds → client-side only MFA check
```

### Pattern 4: Skip MFA Step (Workflow Bypass)
```bash
# After entering password, app sets a "pre-mfa" cookie → redirects to /mfa
# Test: skip /mfa entirely, access /dashboard directly with pre-mfa cookie
# If app grants access without MFA = auth flow bypass = Critical
curl -s -b "session=PRE_MFA_SESSION" https://target.com/dashboard
```

### Pattern 5: Race on MFA Verification
```python
import asyncio, aiohttp

async def verify(session, otp):
    async with session.post("https://target.com/api/mfa/verify",
                            json={"otp": otp}) as r:
        return r.status, await r.text()

async def race():
    cookies = {"session": "YOUR_SESSION"}
    async with aiohttp.ClientSession(cookies=cookies) as s:
        # Fire ~30 concurrent submissions of the SAME OTP to hit the TOCTOU
        # window before the server marks it used. Two requests are NOT enough —
        # they almost always resolve sequentially as "already-used" (false negative).
        # Best done as a single-packet / 20+ HTTP-2-stream attack.
        # NOTE: our enforcer serialises bursts at 1 rps, so this cannot run unless the
        # user lifts the limit for a program that allows races.
        results = await asyncio.gather(*[verify(s, "123456") for _ in range(30)])
        # Race confirmed if >1 success (or 1 success among many "already-used").
        for status, body in results:
            print(status, body)
asyncio.run(race())
```

### Pattern 6: Backup Code Weakness (computed, never guessed)
```
Backup codes: typically 8 alphanumeric = 36^8 = ~2.8T (too large)
Check our OWN codes: only 6-8 digits = 1-10M space; with a measured missing limit that is
a computed risk (report only where accepted). Never submit guessed codes.
Also test: can backup codes be reused after use? Are regenerated codes predictable
(diff two own sets offline)? Is the old set still valid after regeneration?
```

### Pattern 7: "Remember This Device" Trust Escalation
```
1. Complete MFA once on Device A (attacker's browser)
2. Capture the "remember device" cookie
3. Present that cookie from a new IP/browser
4. If MFA skipped = device trust not bound to IP/UA = ATO from any location
```

### Pattern 8: Sibling login host without the gate

The same identity may be gated on the main host and not on the magic-link host, mobile API, legacy SSO or partner portal, and a magic link minted at a low role may survive a promotion. Method and matrix: `hunt-identity-tenancy` §2.5b. Control: a fresh login on the gated host still demands the factor.

### Pattern 9: Passkey / WebAuthn binding

Use playwright's virtual authenticator (CDP `WebAuthn.addVirtualAuthenticator`) in our own browser, own accounts A and B only. Four checks, one ceremony each:
1. **State carry-over:** a passkey registered while the account was in state X (unverified email, pending invite, before an email change or role removal) still signs in after the change.
2. **Registration binding:** start registration as A, finish it with B's session (swap the cookie between `options` and `verify`). Hit = A's credential lands on B.
3. **userHandle check:** assert with A's credential on B's login ceremony. Hit = signed in as B.
4. **SSO fallback:** is "sign in with passkey" offered on an org that enforces SSO, and does it skip the SSO requirement? Same matrix as Pattern 8.
Control: the unmodified ceremony for the right account succeeds, and a plain login to B with A's credential (no swap) fails.

### MFA Chain Escalation
```
No rate limit + no lockout = computed guess-space risk (report only where accepted; never demonstrated by guessing)
Response manipulation = client-side only check = Critical
Skip MFA step = auth flow bypass = Critical
OTP reuse = persistent session hijack = High
```

---

## Related Skills & Chains

- **`hunt-ato`** — MFA bypass is a primitive; ATO is the destination. Chain primitive: cookie theft (via XSS or session-fixation) + no MFA step-up on password-change endpoint = persistent ATO without ever facing the OTP challenge → password rotated, attacker locks victim out.
- **`hunt-race-condition`** — Pattern 5 (OTP race) lives in race-condition territory; load both skills together. Chain primitive: our own valid OTP submitted twice in parallel before the server marks it used → 2 successes = race window confirmed (note: the enforcer serialises requests at the scope rate, so parallel bursts are not testable in this setup; record as a hypothesis only).
- **`hunt-auth-bypass`** — MFA-step-skip is auth-flow bypass at the workflow layer. Chain primitive: pre-MFA cookie issued after password step + direct navigation to `/dashboard` skipping `/mfa` route + server only middleware-gates `/mfa` not `/dashboard` = full post-auth access from password-only state → MFA never enforced because the route gate was misplaced.
- **`hunt-misc`** — Recovery-code dump via `/api/me` is a misc-class info disclosure that becomes Critical when chained. Chain primitive: `/api/me` returns full user object including `backup_codes` array (plaintext, never rotated) → attacker with any read-IDOR or XSS exfils backup codes → uses one backup code → MFA satisfied → ATO without OTP knowledge.
- **`hunt-jwt-crypto`** — when the "MFA satisfied" claim lives in a JWT claim that can be forged. (No OTP wordlists, rate-limit evasion or IP rotation: docs/operating-rules.md forbids them.)
- **`triage-validation`** — Run the Pre-Severity Gate before claiming Critical on an MFA bypass that only works when the attacker already has the password. Standalone MFA bypass is High; chained-with-password-oracle is Critical; chained-with-cookie-theft-only is Critical. The chain question separates the two.

