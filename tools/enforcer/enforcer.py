"""mitmdump addon: the hard boundary for all target traffic.

Runs inside the VPN container's network namespace, so whatever it lets through
leaves via the tunnel or not at all. Per request:
  - allowlist: union of in_scope over engagements listed in active/
    (out_of_scope wins, path entries block only that path); else 403
  - per-host token bucket at the engagement's rules.rate_limit_rps (default 1);
    the request waits for its token, or gets 429 if the wait would exceed MAX_WAIT
  - forced identity: the engagement's identity.json headers and User-Agent
  - JSONL log of every decision and response under /log
It also writes the active union as /data/active-scope.yaml (JSON is YAML) for
the scope/budget hooks.

Listeners: regular proxy on 8081 (toolbox, check), transparent on 8082 (Caido's
own connections are redirected there by iptables). TLS pass-through for
Caido's cloud login is allowed only on the transparent listener.

Self-test without mitmproxy: python3 enforcer.py
"""

from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import json
import os
import re
import time
from pathlib import Path

ROOT = Path(os.environ.get("BB_ROOT", "/bb"))
LOG_DIR = Path(os.environ.get("BB_LOG", "/log"))
DATA_DIR = Path(os.environ.get("BB_DATA", "/data"))
DEFAULT_RPS = 1.0
MAX_WAIT = 15.0
RELOAD_EVERY = 5.0
TRANSPARENT_PORT = 8082
PASSTHROUGH = re.compile(r"(^|\.)caido\.io$")  # Caido cloud auth, Caido's own traffic only
# Caido plugin store downloads (GitHub releases of Caido's own orgs). GET only, never a target.
INFRA_HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "assets.caido.community"}
INFRA_GH_PATH = re.compile(r"^/caido(-community)?/[^/]+/releases/download/")


# Researcher infrastructure, never a target: bug-bounty platforms and the ProtonMail inbox for
# platform aliases (approved by the operator). Any method, no identity headers.
# An active engagement listing one of these hosts still wins (pick() runs first).
PLATFORM = re.compile(r"(^|\.)(hackerone\.com|intigriti\.com|yeswehack\.com|bugcrowd\.com|hackenproof\.com"
                      r"|bugcrowdusercontent\.com|freshdesk\.com|freshworks\.com|cdn-yeswehack\.com|proton\.me|protonmail\.com"
                      r"|okta\.com|oktacdn\.com)$")  # okta: own test IdP org (operator-approved)


# Exact third-party hosts the platforms' own pages need (submit-form captcha widget, attachment upload).
PLATFORM_EXACT = {"challenges.cloudflare.com", "bugcrowd-support.freshdesk.com", "bugcrowd-attachments-us-east-1-production.s3.amazonaws.com"}


def infra_ok(host: str, method: str = "GET", path: str | None = None) -> bool:
    if PLATFORM.search(host) or host in PLATFORM_EXACT:
        return True
    if host not in INFRA_HOSTS or method not in ("GET", "CONNECT"):
        return False
    if path is None or host != "github.com":
        return True
    return bool(INFRA_GH_PATH.match(path))


def _load_yaml(text: str):
    try:
        from ruamel.yaml import YAML  # ships with mitmproxy
        return YAML(typ="safe").load(text) or {}
    except ImportError:
        import yaml
        return yaml.safe_load(text) or {}


def parse_entry(entry):
    """'*.a.com', 'https://a.com/x/*', '10.0.0.0/8' -> (host_pattern, path_pattern)."""
    e = str(entry).strip().lower()
    if not e or " " in e or e.startswith("#"):
        return None
    try:
        return str(ipaddress.ip_network(e, strict=False)), ""
    except ValueError:
        pass
    e = re.sub(r"^[a-z][a-z0-9+.-]*://", "", e)
    host, slash, path = e.partition("/")
    host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return host, (slash + path) if path and path != "*" else ""


def host_match(pat: str, host: str) -> bool:
    if "/" in pat:  # CIDR
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(pat)
        except ValueError:
            return False
    return fnmatch.fnmatchcase(host, pat)


def specificity(pat: str) -> int:
    return 10_000 if "*" not in pat else len(pat)


class Engagement:
    def __init__(self, slug: str, scope: dict, identity: dict):
        self.slug = slug
        self.in_scope = [p for p in map(parse_entry, scope.get("in_scope") or []) if p]
        self.out_scope = [p for p in map(parse_entry, scope.get("out_of_scope") or []) if p]
        # Non-target hosts the in-scope app itself loads (CDN, IdP, signup form), operator-approved.
        # Exact hostnames only; passed through without identity, never tested.
        self.support = {str(h).strip().lower() for h in scope.get("support_hosts") or []
                        if str(h).strip() and "*" not in str(h)}
        # Raw TCP to the researcher's own service instances (e.g. a managed DB the program has us
        # create), operator-approved. Exact "host:port" only; served by tcpgate.py, not mitmproxy.
        self.tcp = {str(t).strip().lower() for t in scope.get("tcp_targets") or []
                    if re.fullmatch(r"[a-z0-9.-]+:\d{1,5}", str(t).strip().lower())}
        rules = scope.get("rules") or {}
        try:
            self.rps = float(rules.get("rate_limit_rps") or DEFAULT_RPS)
        except (TypeError, ValueError):
            self.rps = DEFAULT_RPS
        self.identity = identity

    def score(self, host: str) -> int:
        """0 when the host is not in scope, else how specifically it matched."""
        if any(host_match(h, host) and not p for h, p in self.out_scope):
            return 0
        return max((specificity(h) for h, _ in self.in_scope if host_match(h, host)), default=0)

    def path_blocked(self, host: str, path: str) -> bool:
        path = path.lower()
        return any(p and host_match(h, host) and fnmatch.fnmatchcase(path, p + "*")
                   for h, p in self.out_scope)


def load_active(root: Path) -> list[Engagement]:
    out = []
    active = root / "active"
    for name in sorted(os.listdir(active)) if active.is_dir() else []:
        d = root / "engagements" / name
        try:
            scope = _load_yaml((d / "scope.yaml").read_text())
        except OSError:
            continue
        if str(scope.get("status", "active")).lower() in ("paused", "inactive"):
            continue
        try:
            identity = json.loads((d / "identity.json").read_text())
        except (OSError, ValueError):
            identity = {}
        out.append(Engagement(name, scope, identity))
    return out


def pick(engagements, host: str):
    best, best_score = None, 0
    for e in engagements:
        s = e.score(host)
        if s > best_score:
            best, best_score = e, s
    return best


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

    def reserve(self) -> float | None:
        """Seconds to wait for a token, or None if that is longer than MAX_WAIT."""
        now = time.monotonic()
        self.tokens = min(max(1.0, self.rps), self.tokens + (now - self.last) * self.rps)
        self.last = now
        wait = (1.0 - self.tokens) / self.rps if self.tokens < 1.0 else 0.0
        if wait > MAX_WAIT:
            return None
        self.tokens -= 1.0
        return wait


class Enforcer:
    def __init__(self):
        self.engagements: list[Engagement] = []
        self.loaded_at = 0.0
        self.buckets: dict[str, Bucket] = {}

    # ---- config ----
    def refresh(self):
        if time.monotonic() - self.loaded_at < RELOAD_EVERY:
            return
        self.loaded_at = time.monotonic()
        self.engagements = load_active(ROOT)
        union = {
            "note": "generated by tools/enforcer/enforcer.py from active/; do not edit",
            "active": [e.slug for e in self.engagements],
            "in_scope": sorted({h + p for e in self.engagements for h, p in e.in_scope}),
            "out_of_scope": sorted({h + p for e in self.engagements for h, p in e.out_scope}),
            "support_hosts": sorted({h for e in self.engagements for h in e.support}),
            "rules": {"rate_limit_rps": min((e.rps for e in self.engagements), default=DEFAULT_RPS)},
        }
        try:
            tmp = DATA_DIR / "active-scope.yaml.tmp"
            tmp.write_text(json.dumps(union, indent=1))
            tmp.replace(DATA_DIR / "active-scope.yaml")
        except OSError:
            pass

    def log(self, **rec):
        rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with open(LOG_DIR / time.strftime("proxy-%Y-%m-%d.jsonl"), "a") as f:
            f.write(json.dumps(rec) + "\n")

    @staticmethod
    def transparent(flow) -> bool:
        return flow.client_conn.sockname[1] == TRANSPARENT_PORT

    def deny(self, flow, status: int, reason: str, host: str):
        from mitmproxy import http
        flow.response = http.Response.make(
            status, f"bb-enforcer: {reason}\n".encode(),
            {"Content-Type": "text/plain", "X-BB-Enforcer": reason.split(":")[0]})
        flow.metadata["bb_logged"] = True
        self.log(ev="block", status=status, reason=reason, host=host,
                 method=flow.request.method, url=flow.request.pretty_url,
                 transparent=self.transparent(flow))

    def support_of(self, host: str) -> str:
        return next((e.slug for e in self.engagements if host in e.support), "")

    # ---- mitmproxy hooks ----
    def http_connect(self, flow):
        self.refresh()
        host = flow.request.host.lower()
        if infra_ok(host, "CONNECT") or self.support_of(host):
            return
        if not pick(self.engagements, host):
            self.deny(flow, 403, f"out of scope: {host}", host)

    async def request(self, flow):
        self.refresh()
        host = flow.request.pretty_host.lower().rstrip(".")
        eng = pick(self.engagements, host)
        if not eng and infra_ok(host, flow.request.method, flow.request.path.split("?")[0]):
            flow.metadata["bb"] = {"engagement": "caido-infra"}
            return
        if not eng and self.support_of(host):
            flow.metadata["bb"] = {"engagement": "support:" + self.support_of(host)}
            return
        if not eng:
            return self.deny(flow, 403, f"out of scope: {host}", host)
        if eng.path_blocked(host, flow.request.path.split("?")[0]):
            return self.deny(flow, 403, f"out of scope path: {host}{flow.request.path}", host)
        if self.transparent(flow) and flow.request.host != host:
            flow.request.host = host  # connect by the checked name, never the client's chosen IP
        bucket = self.buckets.setdefault(host, Bucket(eng.rps))
        bucket.rps = eng.rps
        wait = bucket.reserve()
        if wait is None:
            return self.deny(flow, 429, f"rate limit: {host} at {eng.rps} rps", host)
        if wait:
            await asyncio.sleep(wait)
        injected = apply_identity(flow.request.headers, eng.identity)
        flow.metadata["bb"] = {"engagement": eng.slug, "injected": injected, "waited": round(wait, 2)}

    def response(self, flow):
        if flow.metadata.get("bb_logged"):
            return
        meta = flow.metadata.get("bb", {})
        self.log(ev="response", status=flow.response.status_code, host=flow.request.pretty_host,
                 method=flow.request.method, url=flow.request.pretty_url,
                 bytes=len(flow.response.raw_content or b""), transparent=self.transparent(flow), **meta)

    def error(self, flow):
        self.log(ev="error", host=flow.request.pretty_host, url=flow.request.pretty_url,
                 error=str(flow.error), **flow.metadata.get("bb", {}))

    def tcp_start(self, flow):
        # Only TLS pass-through (ignore_hosts) and non-HTTP land here.
        sni = (flow.client_conn.sni or "").lower()
        if self.transparent(flow) and PASSTHROUGH.search(sni):
            self.log(ev="passthrough", host=sni)
            return
        self.log(ev="block", reason="raw tcp", host=sni or str(flow.server_conn.address))
        flow.kill()


if __name__ != "__main__":
    addons = [Enforcer()]
else:
    import tempfile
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
        es = load_active(r)
        assert pick(es, "a.test") and pick(es, "y.a.test") and pick(es, "b.test")
        assert pick(es, "10.1.2.3") and not pick(es, "10.2.0.1")
        assert not pick(es, "x.a.test") and not pick(es, "evil.test") and not pick(es, "a.test.evil")
        assert es[0].path_blocked("a.test", "/admin/users") and not es[0].path_blocked("a.test", "/")
        assert es[0].rps == 2.0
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
