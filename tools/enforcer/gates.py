"""Capability gates (race_burst, scanner, oob), URL redaction for the log, resolver guard."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
from pathlib import Path
from urllib.parse import unquote

RACE_HOLD = 2.0
RACE_COOLDOWN = 60.0
# Public callback services: a payload naming one is refused whether or not oob is on.
CALLBACK_DOMAINS = (
    "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me", "interact.sh", "oastify.com",
    "burpcollaborator.net", "canarytokens.com", "canarytokens.org", "webhook.site", "requestrepo.com",
    "requestbin.net", "requestcatcher.com", "pipedream.net", "beeceptor.com", "dnslog.cn", "ceye.io", "xss.ht",
)


# ---------- log redaction ----------
SECRET_PARAM = re.compile(r"token|secret|passw|pwd|session|signature|code$|key$|^sid$|^sig$|otp$|auth|saml|jwt"
                          r"|assertion|ticket|credential|relaystate", re.I)
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
LINK_WORD = re.compile(r"reset|invit|verif|confirm|activat|magic|token|unsubscribe|password|oob", re.I)
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def _opaque(seg: str) -> bool:
    return (len(seg) >= 32 and re.fullmatch(r"[A-Za-z0-9_=-]+", seg) is not None
            and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg) and not UUID.fullmatch(seg))


def redact(url: str) -> str:
    """Drop OAuth codes, reset tokens and the like; the log is offered as evidence."""
    url, hash_, fragment = url.partition("#")
    path, q, query = url.partition("?")
    head = re.match(r"[a-z]+://[^/]*", path, re.I)
    head = head.group(0) if head else ""
    segs = path[len(head):].split("/")
    for i, seg in enumerate(segs):
        name = seg.split(";", 1)[0]
        if name != seg:
            segs[i] = name + ";REDACTED"
        elif _opaque(seg) or (len(seg) >= 16 and i and LINK_WORD.search(segs[i - 1])):
            segs[i] = "REDACTED"
    pairs = []
    for pair in query.split("&") if q else []:
        k, eq, v = pair.partition("=")
        if eq and v and (SECRET_PARAM.search(unquote(k)) or _opaque(v)):
            pair = k + "=REDACTED"
        pairs.append(pair)
    out = head + "/".join(segs) + q + "&".join(pairs) + (hash_ + "REDACTED" if hash_ else "")
    return JWT.sub("REDACTED", out)


# ---------- resolver ----------
def public_or_listed(address: str, networks) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return (ip.is_global and not ip.is_multicast) or any(ip in n for n in networks)


def guard_resolver(networks):
    """Refuse names that resolve to loopback or private addresses the scope does not list.

    Wraps the running loop's getaddrinfo, so the checked answer is the one connected to.
    """
    loop = asyncio.get_running_loop()
    original = loop.getaddrinfo

    async def getaddrinfo(host, port, **kw):
        found = await original(host, port, **kw)
        ok = [r for r in found if public_or_listed(r[4][0], networks())]
        if not ok:
            raise OSError(f"bb-enforcer: {host} resolves to a non-public address that is not in scope")
        return ok

    loop.getaddrinfo = getaddrinfo


# ---------- oob ----------
def oob_violation(text: str, receiver: str | None, extra, tokens: dict[str, float]) -> str:
    """Why the text may not be sent, or ''. tokens is empty when oob is off for this host.

    Best effort: base64, split strings and other encodings get past this.
    """
    for _ in range(3):
        text = unquote(text)
    low = text.lower()
    now = time.time()
    live = {t for t, expires in tokens.items() if expires > now}
    for domain in {*CALLBACK_DOMAINS, *extra, *([receiver] if receiver else [])}:
        if domain not in low:
            continue
        for m in re.finditer(r"(?<![a-z0-9-])" + re.escape(domain) + r"(?![a-z0-9-]|\.[a-z0-9])", low):
            if domain == receiver and live:
                before = re.search(r"([A-Za-z0-9_-]+)\.$", text[max(0, m.start() - 80):m.start()])
                after = re.match(r"(?::\d+)?/([A-Za-z0-9_-]+)(?:/([A-Za-z0-9_-]+))?", text[m.end():m.end() + 200])
                if {*(before.groups() if before else ()), *(after.groups() if after else ())} & live:
                    continue
            return f"callback domain {domain} without a registered oob token"
    return ""


# ---------- persisted state ----------
def read_state(path: Path) -> dict:
    """{} when absent; raises when it exists and cannot be trusted."""
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: not an object")
    return data


def write_state(path: Path, data: dict):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    tmp.replace(path)


# ---------- scanner ----------
class Tripwire:
    """Scanner off: cap the distinct paths per host and window. On: a daily request budget."""

    def __init__(self):
        self.seen: dict[str, dict[str, float]] = {}

    def check(self, data_dir: Path, slug: str, host: str, path: str, on: bool, cfg: dict) -> str:
        if on:
            state_file = data_dir / "scan-budget.json"
            state = read_state(state_file)
            today = time.strftime("%Y-%m-%d", time.gmtime())
            day, used = state.get(slug) or (today, 0)
            used = used if day == today else 0
            if used >= cfg["budget_per_day"]:
                return f"scanner budget of {cfg['budget_per_day']} requests a day is used up"
            state[slug] = (today, used + 1)
            write_state(state_file, state)
            return ""
        now = time.monotonic()
        seen = self.seen.setdefault(host, {})
        while seen and now - next(iter(seen.values())) > cfg["window_seconds"]:
            del seen[next(iter(seen))]
        if path not in seen and len(seen) >= cfg["distinct_paths"]:
            return (f"scanner tripwire: more than {cfg['distinct_paths']} distinct paths on {host} "
                    f"in {cfg['window_seconds']} s and scanner is off")
        seen.pop(path, None)  # re-insert: the dict stays ordered by last use
        seen[path] = now
        return ""


# ---------- race_burst ----------
class Burst:
    def __init__(self, ident: str, n: int, host: str):
        self.id, self.n, self.host = ident, n, host
        self.size = 0
        self.full, self.done = asyncio.Event(), asyncio.Event()
        self.refused = "race_burst: not released"
        self.released = 0.0
