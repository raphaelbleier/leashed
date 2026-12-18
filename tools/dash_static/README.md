# bb dash (v0 scaffold)

Local, read-only dashboard over repo files. Python 3 stdlib only. No outbound network, never reads `secrets/`, no write endpoints.

- `tools/dash serve [--port N]` - HTTP on 127.0.0.1:8787 (GET only; other methods 405; Host must be 127.0.0.1:PORT or localhost:PORT, else 403; CSP `default-src 'self'`, nosniff, X-Frame-Options DENY).
- `tools/dash build [--out DIR]` - static copy to `${LEASHED_DATA:-./data}/dash/` (opens via file://; traffic page = newest day, last 200 lines, client-side filter only).
- `tools/dash-up` - idempotent background start; pidfile + log in `${LEASHED_DATA:-./data}/dash/` (`dash.pid`, `dash.log`). Runs from the SessionStart hook in `.claude-home/settings.json`.

Pages: Home (submit queue, active engagements, today's proxylog counts), Findings, Engagements, Coverage (surface x class matrix, `!` = negative without evidence), Traffic (`?day=&n=&eng=&host=&status=`; blocks/429 highlighted; secret-looking URL query values redacted).

Data: `notes/submit-queue.md`, `KNOWN` in `tools/submit-watch` (parsed with `ast`, never executed), `engagements/*/{scope.yaml,findings,work/coverage.tsv}`, `active/`, proxylog. Code in `tools/dash_lib/` (`data.py` adapters, `render.py` HTML; all file values escaped). `LEASHED_DASH_ROOT` points the adapters at a fixture tree (testing).

Note: a browser launched with the chain's playwright config proxies localhost through Caido and cannot reach 127.0.0.1:8787; use a config with a loopback proxy bypass, or `curl`.
