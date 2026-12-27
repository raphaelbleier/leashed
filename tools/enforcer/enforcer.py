"""mitmdump addon: the hard boundary for all target traffic.

Runs inside the VPN container's network namespace, so whatever it lets through
leaves via the tunnel or not at all. Per request:
  - the destination is the checked name: Host, SNI and target must agree
  - allowlist: union of in_scope over engagements listed in active/, with ports
    and paths (out_of_scope of any active engagement wins); else 403
  - a token bucket per engagement and per host at rules.rate_limit_rps (default 1);
    the request waits for its token, or gets 429 if the wait would exceed MAX_WAIT
  - forced identity: the engagement's identity.json headers and User-Agent
  - capabilities (race_burst, scanner, oob): off unless scope.yaml proves them
  - JSONL log of every decision and response under /log, secrets redacted
Every error means deny. It also writes the active union as /data/active-scope.yaml
(JSON is YAML) for the scope/budget hooks.

Listeners: regular proxy on 8081 (toolbox, check), transparent on 8082 (Caido's
own connections are redirected there by iptables). TLS pass-through for
Caido's cloud login is allowed only on the transparent listener.
Start it through start.sh, never straight from the checkout.

Self-test without mitmproxy: python3 enforcer.py
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gates import (RACE_COOLDOWN, RACE_HOLD, Burst, Tripwire, guard_resolver, oob_violation,  # noqa: E402
                   read_state, redact, write_state)
from scope import (DEFAULT_RPS, Engagement, excluded, keep_exclusions, listed_networks, load_active,  # noqa: E402,F401
                   load_operator, load_yaml, norm_host, path_variants, pick)

_load_yaml = load_yaml  # used by sibling tools

ROOT = Path(os.environ.get("BB_ROOT", "/bb"))
LOG_DIR = Path(os.environ.get("BB_LOG", "/log"))
DATA_DIR = Path(os.environ.get("BB_DATA", "/data"))
OPERATOR = os.environ.get("BB_OPERATOR", "")
MAX_WAIT = 60.0  # a page load queues dozens of requests at 1 rps
RELOAD_EVERY = 5.0
PASS_RPS = 10.0  # platform, support and infra hosts: a page load needs a burst
PASSTHROUGH = re.compile(r"(^|\.)caido\.io$")  # Caido cloud auth, Caido's own traffic only
# github.com as an infra host serves only Caido plugin store downloads.
INFRA_GH_PATH = re.compile(r"^/caido(-community)?/[^/]+/releases/download/")
METHOD = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
RACE_HEADER = re.compile(r"\s*([A-Za-z0-9_-]{1,64})\s*;\s*n\s*=\s*(\d{1,4})\s*")


def apply_identity(headers, identity: dict) -> list[str]:
    """Force the program's identification onto a header mapping. Returns names set."""
    done = []
    raw = identity.get("headers") or []
    items = raw.items() if isinstance(raw, dict) else (h.split(":", 1) for h in raw if ":" in h)
    for name, value in items:
        headers[name.strip()] = value.strip()
        done.append(name.strip())
    ua = headers.get("User-Agent", "")
    forced = identity.get("user_agent")
    if forced:
        if forced.startswith("Mozilla/"):
            ua = forced  # a full UA string: replace
        elif forced not in ua:
            ua = f"{ua} {forced}".strip()  # a token: must appear in the UA
    for key in ("user_agent_suffix", "user_agent_browser_suffix"):
        suffix = (identity.get(key) or "").strip()
        if suffix and suffix not in ua:
            ua = f"{ua} {suffix}".strip()
    if ua != headers.get("User-Agent", ""):
        headers["User-Agent"] = ua
        done.append("User-Agent")
    return done


class Bucket:
    def __init__(self, rps: float):
        self.rps, self.tokens, self.last = rps, max(1.0, rps), time.monotonic()

    def delay(self) -> float:
        """Refill, then the seconds until the next token."""
        now = time.monotonic()
        self.tokens = min(max(1.0, self.rps), self.tokens + (now - self.last) * self.rps)
        self.last = now
        return (1.0 - self.tokens) / self.rps if self.tokens < 1.0 else 0.0

    def reserve(self, *others: Bucket) -> float | None:
        """Take a token from every bucket; seconds to wait, or None if longer than MAX_WAIT."""
        buckets = (self, *others)
        wait = max(b.delay() for b in buckets)
        if wait > MAX_WAIT:
            return None
        for b in buckets:
            b.tokens -= 1.0
        return wait


class Enforcer:
    def __init__(self):
        self.engagements: list[Engagement] = []
        self.operator = load_operator(Path(os.devnull))
        self.loaded_at = float("-inf")
        self.buckets: dict[str, Bucket] = {}
        self.bursts: dict[str, Burst] = {}
        self.tripwire = Tripwire()
        self.tasks: set = set()
        self.reported: set[str] = set()
        self.broken = ""

    # ---- config ----
    def refresh(self):
        if time.monotonic() - self.loaded_at < RELOAD_EVERY:
            return
        self.loaded_at = time.monotonic()
        try:
            engagements = load_active(ROOT)
            state_file = DATA_DIR / "exclusions.json"
            kept = read_state(state_file)
            state = keep_exclusions(engagements, kept)
            if state != kept:
                write_state(state_file, state)
            self.engagements = engagements
            self.operator = load_operator(Path(OPERATOR or DATA_DIR / "operator.yaml"))
        except Exception as e:
            self.engagements = []
            self.report({f"cannot load config, denying everything: {type(e).__name__}: {e}"})
            return
        problems = set(self.operator["warnings"])
        for e in self.engagements:
            problems.update(f"engagement {e.slug} DISABLED: {m}" for m in e.errors)
            problems.update(f"engagement {e.slug}: {m}" for m in e.warnings)
        self.report(problems)
        self.write_union()

    def report(self, problems: set):
        """Log each config problem once, again if it comes back."""
        for message in sorted(problems - self.reported):
            logging.warning(f"bb-enforcer: {message}")
            try:
                self.log(ev="config", message=message)
            except OSError:
                pass
        self.reported = problems

    def write_union(self):
        engs = self.engagements
        union = {
            "note": "generated by tools/enforcer/enforcer.py from active/; do not edit",
            "active": [e.slug for e in engs],
            "disabled": [e.slug for e in engs if e.errors],
            "in_scope": sorted({h + p for e in engs for h, p in e.in_scope}),
            "out_of_scope": sorted({h + p for e in engs for h, p in e.out_scope}),
            "support_hosts": sorted({h for e in engs for h in e.support}),
            "capabilities": {e.slug: e.caps for e in engs if e.caps},
            "rules": {"rate_limit_rps": min((e.rps for e in engs if not e.errors), default=DEFAULT_RPS)},
        }
        try:
            tmp = DATA_DIR / "active-scope.yaml.tmp"
            tmp.write_text(json.dumps(union, indent=1))
            tmp.chmod(0o644)  # the host's hooks read it
            tmp.replace(DATA_DIR / "active-scope.yaml")
        except OSError as e:
            logging.warning(f"bb-enforcer: cannot write active-scope.yaml: {e}")

    def log(self, **rec):
        rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with open(LOG_DIR / time.strftime("proxy-%Y-%m-%d.jsonl"), "a") as f:
            f.write(json.dumps(rec) + "\n")

    @staticmethod
    def transparent(flow) -> bool:
        # not sockname: mitmproxy overwrites it with the original destination
        return flow.client_conn.proxy_mode.type_name == "transparent"

    def deny(self, flow, status: int, reason: str, host: str):
        from mitmproxy import http
        flow.response = http.Response.make(
            status, f"bb-enforcer: {reason}\n".encode("utf-8", "replace"),
            {"Content-Type": "text/plain", "X-BB-Enforcer": reason.split(":")[0]})
        flow.metadata["bb_logged"] = True
        self.log(ev="block", status=status, reason=reason, host=host,
                 method=flow.request.method, url=redact(flow.request.pretty_url),
                 transparent=self.transparent(flow))

    def fail(self, flow, error: Exception):
        """An exception in a hook would forward the flow: refuse it instead."""
        logging.error(f"bb-enforcer: {type(error).__name__}: {error}")
        try:
            self.deny(flow, 502, "internal error", "")
        except Exception:
            if flow.response is None:
                flow.kill()

    def pass_label(self, host: str, port: int, method: str, path: str | None) -> str:
        """Non-target hosts that pass without identity: platform, infra, support, the oob receiver."""
        if port != 443:
            return ""
        op = self.operator
        if host in op["platform_hosts"]:
            return "platform"
        if host in op["infra_hosts"] and method in ("GET", "CONNECT"):
            if path is None or host != "github.com" or all(map(INFRA_GH_PATH.match, path_variants(path)[1:])):
                return "caido-infra"
        slug = next((e.slug for e in self.engagements if host in e.support), "")
        if slug:
            return "support:" + slug
        if host == op["receiver"] and method in ("GET", "CONNECT") and any("oob" in e.caps for e in self.engagements):
            return "oob-receiver"
        return ""

    def bucket(self, key: str, rps: float) -> Bucket:
        b = self.buckets.setdefault(key, Bucket(rps))
        b.rps = rps
        return b

    def buckets_for(self, meta_engagement: str, host: str) -> list[Bucket] | None:
        eng = next((e for e in self.engagements if e.slug == meta_engagement), None)
        if eng:  # the engagement bucket stops wildcard hosts from multiplying the rate
            return [self.bucket("engagement:" + eng.slug, eng.rps), self.bucket(host, eng.rps)]
        return [self.bucket("pass:" + host, PASS_RPS)]

    def oob_check(self, flow, eng, host: str, body: bytes, url: str = "") -> str:
        op = self.operator
        cap = eng.caps.get("oob") if eng else None
        tokens = eng.oob_tokens if cap and host in cap["hosts"] else {}
        headers = "\n".join(f"{k}: {v}" for k, v in flow.request.headers.items()) if url else ""
        text = "\n".join((url, headers, body.decode("utf-8", "replace")))
        return oob_violation(text, op["receiver"], op["callback_domains"], tokens)

    # ---- mitmproxy hooks ----
    def running(self):
        try:
            guard_resolver(lambda: listed_networks(self.engagements))
            self.refresh()  # the hooks need active-scope.yaml before the first request
            self.tasks.add(asyncio.get_running_loop().create_task(self._tick()))
        except Exception as e:
            self.broken = f"startup failed: {type(e).__name__}: {e}"
            logging.error(f"bb-enforcer: {self.broken}")

    async def _tick(self):
        while True:
            await asyncio.sleep(RELOAD_EVERY)
            try:
                self.refresh()
            except Exception as e:
                logging.error(f"bb-enforcer: reload: {e}")

    def tls_clienthello(self, data):
        try:
            sni = data.client_hello.sni or ""
            if data.context.client.proxy_mode.type_name == "transparent" and PASSTHROUGH.search(sni) \
                    and norm_host(sni) == sni:
                data.context.server.address = (sni, 443)  # by name, not the client's chosen IP
                self.log(ev="passthrough", host=sni)
                data.ignore_connection = True
        except Exception as e:  # not ignored: the connection stays under the enforcer
            logging.error(f"bb-enforcer: clienthello: {e}")

    def http_connect(self, flow):
        try:
            self.refresh()
            host, port = norm_host(flow.request.host), flow.request.port
            if host and not self.broken and not excluded(self.engagements, host, port):
                if any(e.score(host, port) for e in self.engagements):
                    return
                if not any(e.lists(host) for e in self.engagements) and self.pass_label(host, port, "CONNECT", None):
                    return
            self.deny(flow, 403, f"out of scope: {flow.request.host}:{port}", flow.request.host)
        except Exception as e:
            self.fail(flow, e)

    async def request(self, flow):
        try:
            await self._request(flow)
        except Exception as e:
            self.fail(flow, e)

    async def _request(self, flow):
        self.refresh()
        req = flow.request
        transparent = self.transparent(flow)
        host = norm_host(req.pretty_host)
        if self.broken:
            return self.deny(flow, 502, f"enforcer broken: {self.broken}", req.pretty_host)
        if host is None:
            return self.deny(flow, 403, f"invalid host: {req.pretty_host!r}", req.pretty_host)
        if req.method == "CONNECT":
            return self.deny(flow, 405, "nested CONNECT", host)
        # an HTTP/1.x authority here is an absolute-form target: the server would read that, not Host
        path = req.path
        if not (path.startswith("/") or (path == "*" and req.method == "OPTIONS")) \
                or (not req.is_http2 and req.authority) or not METHOD.fullmatch(req.data.method) \
                or any(c <= " " or c == "\x7f" for c in path):
            return self.deny(flow, 403, f"bad request line for {host}", host)
        sni = flow.client_conn.sni
        if sni and norm_host(sni) != host:  # before the destination: a coalesced request must get 421
            return self.deny(flow, 421, f"SNI does not match Host: {sni} / {host}", host)
        if not transparent and norm_host(req.host) != host:
            return self.deny(flow, 403, f"destination does not match Host: {req.host} / {host}", host)
        if req.host != host:
            req.host = host  # connect by the checked name, never the client's chosen IP
        port = req.port
        authority = f"[{host}]" if ":" in host else host
        if port != (443 if req.scheme == "https" else 80):
            authority = f"{authority}:{port}"
        if req.host_header != authority:
            req.host_header = authority
        if not req.is_http2:
            req.authority = ""  # origin-form upstream
        race = req.headers.get("X-BB-Race")
        for name in {k.lower() for k in req.headers}:
            if name.startswith("x-bb-"):
                del req.headers[name]
        variants = path_variants(path)
        if variants is None:
            return self.deny(flow, 403, f"unparsable path on {host}", host)
        engs = self.engagements
        if excluded(engs, host, port):
            return self.deny(flow, 403, f"out of scope: {host}", host)
        if excluded(engs, host, port, path):
            return self.deny(flow, 403, f"out of scope path: {host}{redact(path)}", host)
        eng = pick(engs, host, port, path)
        if not eng:
            listed = any(e.lists(host) for e in engs)
            label = "" if listed else self.pass_label(host, port, req.method, path)
            if not label:
                what = f"port or path of {host}:{port}{redact(path)}" if listed else host
                return self.deny(flow, 403, f"out of scope: {what}", host)
            if label.startswith("support:"):
                why = self.oob_check(flow, None, host, req.get_content(strict=False) or b"", req.pretty_url)
                if why:
                    return self.deny(flow, 403, f"oob: {why}", host)
            wait = self.bucket("pass:" + host, PASS_RPS).reserve()
            if wait is None:
                return self.deny(flow, 429, f"rate limit: {host}", host)
            if wait:
                await asyncio.sleep(wait)
                self.refresh()
                if excluded(self.engagements, host, port, path) or any(e.lists(host) for e in self.engagements) \
                        or self.pass_label(host, port, req.method, path) != label:
                    return self.deny(flow, 403, f"scope revoked while the request waited: {host}", host)
            self.forward(flow, engagement=label)
            return

        why = self.oob_check(flow, eng, host, req.get_content(strict=False) or b"", req.pretty_url)
        if why:
            return self.deny(flow, 403, f"oob: {why}", host)
        scanner = eng.caps.get("scanner")
        why = self.tripwire.check(DATA_DIR, eng.slug, host, variants[2],
                                  bool(scanner and host in scanner["hosts"]), self.operator)
        if why:
            return self.deny(flow, 429, why, host)
        slug = eng.slug
        meta = {"engagement": slug}
        if race is not None:
            info = await self.race(flow, eng, host, race)
            if info is None:
                return
            meta.update(info)
        else:
            buckets = self.buckets_for(eng.slug, host)
            wait = buckets[0].reserve(*buckets[1:])
            if wait is None:
                return self.deny(flow, 429, f"rate limit: {host} at {eng.rps} rps", host)
            if wait:
                await asyncio.sleep(wait)
            meta["waited"] = round(wait, 2)
        self.refresh()  # the rules may have changed while the request waited
        eng = pick(self.engagements, host, port, path)
        if not eng or eng.slug != slug or excluded(self.engagements, host, port, path):
            return self.deny(flow, 403, f"scope revoked while the request waited: {host}", host)
        meta["injected"] = apply_identity(req.headers, eng.identity)
        self.forward(flow, **meta)

    def forward(self, flow, **meta):
        """Write the request line first: if that fails, the exception refuses the request.

        No "engagement" key: readers of the log count the lines that carry one.
        """
        req = flow.request
        self.log(ev="request", eng=meta["engagement"], host=req.pretty_host, method=req.method,
                 url=redact(req.pretty_url), transparent=self.transparent(flow))
        flow.metadata["bb"] = meta

    # ---- race_burst ----
    async def race(self, flow, eng, host: str, header: str) -> dict | None:
        """Hold one member until the burst is complete. None: refused, the response is set."""
        cap = eng.caps.get("race_burst")
        if not cap or host not in cap["hosts"]:
            return self.deny(flow, 403, f"race_burst: not enabled for {host}", host)
        m = RACE_HEADER.fullmatch(header)
        if not m or not 2 <= int(m.group(2)) <= cap["max"]:
            return self.deny(flow, 403, f"race_burst: want 'X-BB-Race: id;n=N' with 2 <= N <= {cap['max']}", host)
        ident, n = m.group(1), int(m.group(2))
        burst = self.bursts.get(eng.slug)
        if burst is None:
            left = read_state(DATA_DIR / "race-cooldown.json").get(eng.slug, 0) - time.time()
            if left > 0:
                return self.deny(flow, 429, f"race_burst: cooling down for {left:.0f} s", host)
            # reserved and persisted before the first await, so neither a crash nor a restart resets it
            self.cool_down(eng.slug, RACE_HOLD + max(RACE_COOLDOWN, n / eng.rps))
            burst = self.bursts[eng.slug] = Burst(ident, n, host)
            task = asyncio.get_running_loop().create_task(self.release(eng.slug, burst))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
        elif (burst.id, burst.n, burst.host) != (ident, n, host) or burst.size >= burst.n:
            return self.deny(flow, 429, "race_burst: not a member of the open burst", host)
        burst.size += 1
        index, arrived = burst.size, time.time()
        if burst.size == n:
            burst.full.set()
        await burst.done.wait()
        if burst.refused:
            return self.deny(flow, 429, burst.refused, host)
        return {"race": ident, "index": index, "n": n,
                "arrived": round(arrived, 4), "released": round(burst.released, 4)}

    def cool_down(self, slug: str, seconds: float):
        state_file = DATA_DIR / "race-cooldown.json"
        state = read_state(state_file)
        state[slug] = time.time() + seconds
        write_state(state_file, state)

    async def release(self, slug: str, burst: Burst):
        try:
            try:
                await asyncio.wait_for(burst.full.wait(), RACE_HOLD)
            except asyncio.TimeoutError:
                burst.refused = f"race_burst: incomplete, {burst.size} of {burst.n} arrived"
                return
            self.loaded_at = float("-inf")
            self.refresh()
            eng = pick(self.engagements, burst.host)
            cap = eng.caps.get("race_burst") if eng and eng.slug == slug else None
            if not cap or burst.host not in cap["hosts"] or burst.n > cap["max"]:
                burst.refused = "race_burst: revoked during the hold"
                return
            for b in self.buckets_for(slug, burst.host):
                b.delay()
                b.tokens -= burst.n
            self.cool_down(slug, max(RACE_COOLDOWN, burst.n / eng.rps))
            burst.released, burst.refused = time.time(), ""
        finally:
            self.bursts.pop(slug, None)
            burst.done.set()

    async def websocket_message(self, flow):
        try:
            message = flow.websocket.messages[-1]
            self.refresh()
            meta = flow.metadata.get("bb", {})
            slug, host = meta.get("engagement", ""), flow.request.host
            port, path = flow.request.port, flow.request.path

            def allowed():
                eng = next((e for e in self.engagements if e.slug == slug), None)
                return not excluded(self.engagements, host, port, path) and (
                    eng.score(host, port, path) if eng else self.pass_label(host, port, "GET", path) == slug), eng

            ok, eng = allowed()
            record = dict(ev="websocket", host=host, url=redact(flow.request.pretty_url), engagement=slug,
                          from_client=message.from_client, bytes=len(message.content))
            if not ok:
                message.drop()  # kill() alone still relays this frame
                self.log(**record, blocked="out of scope")
                return flow.kill()
            if message.from_client:
                why = self.oob_check(flow, eng, host, message.content)
                buckets = self.buckets_for(slug, host)
                wait = None if why else buckets[0].reserve(*buckets[1:])
                if wait is None:
                    message.drop()
                    return self.log(**record, blocked=why or "rate limit")
                if wait:
                    await asyncio.sleep(wait)
                    self.refresh()
                    if not allowed()[0]:
                        message.drop()
                        self.log(**record, blocked="out of scope")
                        return flow.kill()
            self.log(**record)
        except Exception as e:
            logging.error(f"bb-enforcer: websocket: {type(e).__name__}: {e}")
            flow.websocket.messages[-1].drop()
            flow.kill()

    def response(self, flow):
        if flow.metadata.get("bb_logged"):
            return
        meta = flow.metadata.get("bb", {})
        self.log(ev="response", status=flow.response.status_code, host=flow.request.pretty_host,
                 method=flow.request.method, url=redact(flow.request.pretty_url),
                 bytes=len(flow.response.raw_content or b""), transparent=self.transparent(flow), **meta)

    def error(self, flow):
        self.log(ev="error", host=flow.request.pretty_host, url=redact(flow.request.pretty_url),
                 error=str(flow.error), **flow.metadata.get("bb", {}))

    def tcp_start(self, flow):
        # rawtcp=false keeps non-HTTP from being relayed; killing here would not stop it.
        flow.kill()
        self.log(ev="block", reason="raw tcp", host=str(flow.server_conn.address))


if __name__ != "__main__":
    addons = [Enforcer()]
else:
    import tempfile
    Enforcer()
    with tempfile.TemporaryDirectory() as td:
        r = Path(td)
        (r / "active").mkdir()
        d = r / "engagements" / "t"
        d.mkdir(parents=True)
        (d / "scope.yaml").write_text(
            "in_scope:\n  - '*.a.test'\n  - a.test\n  - 10.1.0.0/16\n  - 'https://b.test/*'\n"
            "out_of_scope:\n  - x.a.test\n  - a.test/admin\nrules:\n  rate_limit_rps: 2\n")
        (d / "identity.json").write_text(json.dumps(
            {"user_agent": "-BB-31337", "headers": ["X-HackerOne-Research: me"]}))
        assert load_active(r) == [], "not active, not allowed"
        (r / "active" / "t").touch()
        (r / "active" / "CHANGELOG.md").touch()
        es = load_active(r)
        assert [e.slug for e in es] == ["t"]
        assert pick(es, "a.test") and pick(es, "y.a.test") and pick(es, "b.test")
        assert pick(es, "10.1.2.3") and not pick(es, "10.2.0.1")
        assert not pick(es, "x.a.test") and not pick(es, "evil.test") and not pick(es, "a.test.evil")
        assert es[0].path_blocked("a.test", "/admin/users") and not es[0].path_blocked("a.test", "/")
        assert es[0].rps == 2.0
        wide = Engagement("w", {"in_scope": ["*.a.test"], "out_of_scope": ["shop.*", "*mail*"]}, {})
        assert wide.score("x.a.test") and not wide.score("shop.a.test") and not wide.score("webmail.a.test")
        assert Engagement("w", {"in_scope": ["shop.*"]}, {}).errors, "wide wildcards only exclude"
        assert Engagement("w", {"in_scope": ["a.test"], "out_of_scope": ["*"]}, {}).errors, "a bare * is no entry"
        h = {"User-Agent": "Mozilla/5.0 Chrome"}
        assert set(apply_identity(h, es[0].identity)) == {"X-HackerOne-Research", "User-Agent"}
        assert h["User-Agent"] == "Mozilla/5.0 Chrome -BB-31337" and h["X-HackerOne-Research"] == "me"
        assert apply_identity(h, es[0].identity) == ["X-HackerOne-Research"], "idempotent UA"
        h = {"User-Agent": "curl/8"}
        apply_identity(h, {"user_agent": "Mozilla/5.0 (X11) BugBounty"})
        assert h["User-Agent"] == "Mozilla/5.0 (X11) BugBounty"
        b = Bucket(1.0)
        assert b.reserve() == 0.0 and 0.9 < b.reserve() <= 1.0
    print("enforcer selftest ok")
