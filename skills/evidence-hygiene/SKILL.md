---
name: evidence-hygiene
description: Capture and redact bug bounty evidence - marker data instead of real secrets, token/cookie redaction in screenshots, raw HTTP and HAR (jq filter), other-user PII rules, screenshot order and naming, ≤2 min mp4 video via playwright-cli, standalone poc.py hygiene (no secrets, no local paths), post-submission token rotation. Use BEFORE taking any PoC screenshot or video, before attaching raw HTTP/HAR/script output, and when assembling the attachment set for report-writing.
---

# Evidence hygiene

Evidence has to convince a triager and nothing more. It must never carry a live credential, another real person's data or our local setup.
All capture traffic goes through the chain (playwright-cli with its config, `docker exec bb-toolbox ...`). The proxy log at `$LEASHED_DATA/proxylog/` is the raw record. Attachments are redacted copies.

## 1. Data classes

| class | examples | treatment |
|---|---|---|
| Our live credentials | session cookies, Bearer/JWT, API keys, refresh tokens, CSRF tokens bound to a session, invite/reset links | **always redact**, and rotate after submission (section 7) |
| Secrets the bug exposes | the leaked signing secret, API key or webhook secret | use a **marker** we planted (`BBMARKER-<id>-<rand>`); if a real vendor-generated secret shows, redact all but 4 chars and rotate it |
| Other real users' PII | names, emails, phones, addresses, faces | should never occur (own accounts only). If it does, stop, black-bar it, and record it in the report's cleanup line |
| Triager-useful metadata | request/trace IDs, timestamps, our aliases and UIDs, tenant IDs of **our** tenants, endpoint, status, response shape | **leave visible** |
| Our environment | home-directory paths, `secrets/`, Caido/enforcer/toolbox names, VPN IP (unless the program asks for the IP) | remove from anything attached |

## 2. Screenshots

- Show: the identity (avatar, role page) -> the denied control -> the bypass result -> the effect in the victim/owner view.
- Name them `NN-<what-it-shows>.png` (`03-viewer-project-deleted.png`) and reference them by name in the report.
- Before capturing: no request-headers panel, no cookie storage view, no token in the URL bar. In Caido, screenshot the response pane, not the full request.
- After capturing: open it at full size and look for any token prefix (`eyJ`, `sk_`, `Bearer`, the cookie name). Black-bar what you find. Never blur, which is reversible.
- Take all shots in one session at one window size (1280 wide). Translate non-English labels in the caption.

## 3. Raw HTTP, HAR, script output

- `raw-http.txt`: one block per step, request then response, with credentials replaced by `<L_TOKEN>`/`<A_TOKEN>` placeholders. Keep every other header the server needs, including the program identity header and version headers. Trim response bodies to the lines that prove the point, and mark the cut with `[...]`.
- HAR (only if asked): sanitize, then grep.
  ```bash
  jq '.log.entries |= map(
    (.request.headers  |= map(if (.name|ascii_downcase) as $n | ["cookie","authorization","x-csrf-token","x-api-key"] | index($n) then .value="<REDACTED>" else . end)) |
    (.response.headers |= map(if (.name|ascii_downcase)=="set-cookie" then .value="<REDACTED>" else . end)) |
    (.request.cookies  |= map(.value="<REDACTED>")) | (.response.cookies |= map(.value="<REDACTED>")))' in.har > out.har
  grep -c -E 'eyJ|Bearer [A-Za-z0-9]|<first 6 chars of each live token>' out.har   # must print 0
  ```
- `poc.py` and its output: tokens only from env vars, never in the file or in printed lines. Print status codes and marker matches, not full bodies with secrets. No local paths, no proxy settings, no dependency on our tools.
- Grep the whole attachment folder for live token prefixes before upload.

## 4. Video (≤ 2 min, mp4, attached)

- Record with `playwright-cli video-start NN-<what>.webm` ... `video-stop` in the engagement's headless session (see the playwright-cli skill, video-recording reference). Use `video-chapter` for step titles instead of narration.
- Script: identity and role page (5 s) -> prerequisite state (object exists, as owner) -> the UI denying or hiding the action (if API-only) -> the bypass (UI action, or the request sent from the browser console/Caido with the token pane out of frame) -> the effect in the owner/victim view -> the negative control failing.
- Convert locally and keep it small: `ffmpeg -i in.webm -c:v libx264 -crf 28 -preset slow -an -vf scale=1280:-2 out.mp4`. Check the duration is ≤ 2:00 (`ffprobe`), and cut if not.
- Watch it once in full before attaching. No token may be visible in any frame.
- Attach it to the report directly. Never use YouTube, Drive or Loom (Intigriti forbids external hosting; triagers won't follow links).

## 5. Capture order (state-changing findings)

1. Before: the object/state as the owner sees it.
2. Control: the low role denied on the primary path.
3. Bug: the bypass request and response.
4. After: the changed state as the owner sees it (and the audit log if it shows the actor).
5. Negative control: the identity that must fail does fail.
6. Cleanup: the restored state, or the deleted test objects.

## 6. Folder layout per finding

```
findings/<id>/
  README.md        claim sentence, triage verdicts, severity (single source of truth)
  report.md        from notes/templates/
  FACTS.md         only for programs that ban AI-written text
  poc.py           standalone, stdlib
  poc-run-ours.txt run through the chain
  poc-run-fresh.txt run by the fresh agent on new accounts
  raw-http.txt
  evidence/NN-*.png, NN-*.mp4
  SUBMITTED.md     after submission: ID, URL, date, state
```
Unredacted originals stay local in `evidence/raw/` and are never attached. Bulky originals go under `$LEASHED_DATA/`.

## 7. After submission

- Rotate everything that appears in any attachment, even redacted: log out (new session), revoke the API tokens and keys used, and change test-account passwords if they appear anywhere.
- Delete the test objects unless the triager may need them. Keep the markers until triage is done, then clean up and note it in SUBMITTED.md.
- Share unredacted material only through the platform thread, only on request. No public mention until the program allows disclosure.
