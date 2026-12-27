"""Strict scope.yaml / identity.json / operator.yaml parsing and matching. No mitmproxy import.

Rule of thumb: anything that cannot be parsed narrows what is allowed, never widens it. An
unparsable scope entry disables its engagement (its readable out_of_scope entries stay in force).
"""
from __future__ import annotations

import difflib
import fnmatch
import ipaddress
import json
import math
import os
import re
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlsplit

DEFAULT_RPS = 1.0
DEFAULT_PORTS = (80, 443)
CAPABILITIES = ("race_burst", "scanner", "oob")
KEYS = ("in_scope", "out_of_scope", "support_hosts", "tcp_targets", "rules", "capabilities", "ports", "status",
        "target", "scope_notes")
RACE_MAX = 20  # hard cap; a scope file may only lower it
LABEL = re.compile(r"[a-z0-9_-]{1,63}")
WILD_LABEL = re.compile(r"[a-z0-9_*-]{1,63}")


def load_yaml(text: str):
    try:
        from ruamel.yaml import YAML  # ships with mitmproxy
        data = YAML(typ="safe", pure=True).load(text)
    except ImportError:
        import yaml
        data = yaml.safe_load(text)
    return {} if data is None else data


def norm_host(host, wildcard: bool = False, wide: bool = False) -> str | None:
    """Canonical lower-case IDNA host or IP literal, None when it is not one. wide: '*' anywhere."""
    if not isinstance(host, str):
        return None
    h = host.lower()
    if h.endswith("."):
        h = h[:-1]
    if "%" in h:
        return None
    try:
        return ipaddress.ip_address(h).compressed
    except ValueError:
        pass
    labels = []
    for label in h.split("."):
        if not label.isascii():
            try:
                enc = label.encode("idna")
                if enc.decode("idna") != label:  # IDNA2003 mapping would name a different host
                    return None
                label = enc.decode("ascii")
            except UnicodeError:
                return None
        if not (WILD_LABEL if wildcard else LABEL).fullmatch(label):
            return None
        labels.append(label)
    if re.fullmatch(r"\d+|0x[0-9a-f]*", labels[-1]):  # resolvers read these as IP addresses
        return None
    if wide:
        return ".".join(labels) if re.search(r"[a-z0-9]", h) else None  # not a bare '*'
    if any("*" in x for x in labels) and (len(labels) < 3 or any("*" in x for x in labels[-2:])):
        return None
    return ".".join(labels)


# ---------- paths ----------
def _canon(path: str) -> str:
    """Collapse slashes, resolve dot segments, drop ;params, lower-case."""
    s = path.replace("\\", "/")
    out = []
    for seg in s.split("/"):
        seg = seg.split(";", 1)[0]
        if seg in ("", "."):
            continue
        if seg == "..":
            if out:
                out.pop()
        else:
            out.append(seg)
    tail = "/" if out and s.endswith(("/", "/.", "/..")) else ""
    return ("/" + "/".join(out) + tail).lower()


def path_variants(path: str) -> tuple[str, str, str] | None:
    """(as sent, normalised, fully decoded and normalised); None when it does not settle."""
    p = path.split("?", 1)[0].split("#", 1)[0]
    decoded = p
    for _ in range(5):
        step = unquote(decoded)
        if step == decoded:
            break
        decoded = step
    else:
        return None
    if any(ord(c) < 32 for c in decoded):
        return None
    return p.lower(), _canon(p), _canon(decoded)


# ---------- entries ----------
class Entry(tuple):
    """(host_pattern, path_pattern), plus .port (None: not named)."""

    def __new__(cls, host: str, path: str = "", port: int | None = None):
        self = super().__new__(cls, (host, path))
        self.port = port
        return self


def _port(text: str) -> int:
    if not re.fullmatch(r"\d{1,5}", text) or not 0 < int(text) < 65536:
        raise ValueError("bad port")
    return int(text)


def parse_exclusion(entry) -> Entry:
    """An out_of_scope entry: 'shop.*' or '*mail*' only narrow the scope, so any wildcard is fine."""
    return parse_entry(entry, wide=True)


def parse_entry(entry, wide: bool = False) -> Entry:
    """'*.a.test', 'https://a.test:8443/x/*', '10.0.0.0/8'. Raises ValueError on anything else."""
    if not isinstance(entry, str):
        raise ValueError("not a string")
    e = entry.strip()
    if not e or any(c.isspace() or ord(c) < 32 for c in e):
        raise ValueError("empty or contains spaces (free text belongs in scope_notes)")
    try:
        return Entry(str(ipaddress.ip_network(e, strict=False)))
    except ValueError:
        pass
    m = re.match(r"([a-z][a-z0-9+.-]*)://", e, re.I)
    if m:
        if m.group(1).lower() not in ("http", "https", "ws", "wss"):
            raise ValueError("unsupported scheme")
        e = e[m.end():]
    authority, slash, path = e.partition("/")
    if "?" in e or "#" in e or "@" in authority:
        raise ValueError("query, fragment and userinfo are not scope")
    port = None
    bracket = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::(.*))?", authority)
    if bracket:
        authority = bracket.group(1)
        port = _port(bracket.group(2)) if bracket.group(2) is not None else None
    elif authority.count(":") == 1:
        authority, _, text = authority.partition(":")
        port = _port(text)
    host = norm_host(authority, wildcard=True, wide=wide)
    if host is None:
        raise ValueError("not a host name, IP, CIDR or leading wildcard")
    if path:
        variants = path_variants("/" + path)
        if variants is None:
            raise ValueError("unparsable path")
        path = variants[2]
    return Entry(host, "" if path in ("", "/", "/*") else path, port)


def parse_exact(name) -> str:
    """An exact host name: no wildcard, port, path or scheme."""
    host = norm_host(name.strip()) if isinstance(name, str) else None
    if host is None:
        raise ValueError("not an exact host name")
    return host


def host_match(pat: str, host: str) -> bool:
    if "/" in pat:  # CIDR
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(pat)
        except ValueError:
            return False
    return fnmatch.fnmatchcase(host, pat)


def specificity(pat: str) -> int:
    return 10_000 if "*" not in pat else len(pat)


def _path_in(pat: str, path: str) -> bool:
    """in_scope path: whole segments only, unless the entry ends in a wildcard."""
    return fnmatch.fnmatchcase(path, pat) or (
        not pat.endswith("*") and fnmatch.fnmatchcase(path, pat.rstrip("/") + "/*"))


def _path_out(pat: str, path: str) -> bool:
    """out_of_scope path: prefix match, and '/x/' or '/x/*' also covers '/x'."""
    return fnmatch.fnmatchcase(path, pat + "*") or (
        pat.endswith(("/", "/*")) and path == pat.rstrip("*").rstrip("/"))


# ---------- engagement ----------
def _ports(raw) -> set[int]:
    out: set[int] = set()
    if raw is None:
        return out
    for item in raw if isinstance(raw, list) else [raw]:
        if isinstance(item, bool) or not isinstance(item, (int, str)):
            raise ValueError("not a port")
        for part in re.split(r"[,\s]+", str(item).strip()):
            lo, dash, hi = part.partition("-")
            first = _port(lo)
            out.update(range(first, (_port(hi) if dash else first) + 1))
    return out


def identity_error(identity) -> str:
    if not isinstance(identity, dict):
        return "not an object"
    headers = identity.get("headers") or []
    if isinstance(headers, dict):
        pairs = list(headers.items())
    elif isinstance(headers, list) and all(isinstance(h, str) and ":" in h for h in headers):
        pairs = [h.split(":", 1) for h in headers]
    else:
        return "headers must be an object or a list of 'Name: value'"
    values = [x for pair in pairs for x in pair]
    values += [identity.get(k) or "" for k in ("user_agent", "user_agent_suffix", "user_agent_browser_suffix")]
    if not all(isinstance(v, str) and "\r" not in v and "\n" not in v for v in values):
        return "header names, values and user agents must be one-line strings"
    return ""


class Engagement:
    def __init__(self, slug: str, scope, identity):
        self.slug = slug
        self.errors: list[str] = []    # any of these disables the engagement
        self.warnings: list[str] = []  # a capability that is off, with the reason
        self.unreadable = False
        self.oob_tokens: dict[str, float] = {}
        if not isinstance(scope, dict):
            self.errors.append("scope.yaml: top level is not a mapping")
            self.unreadable, scope = True, {}
        self._unknown_keys(scope)
        if identity is None:
            self.warnings.append("identity.json: missing: no program header or User-Agent is added")
            identity = {}
        self.in_scope = self._list(scope, "in_scope", parse_entry)
        self.out_scope = self._list(scope, "out_of_scope", parse_exclusion)
        # Non-target hosts the in-scope app itself loads (CDN, IdP, signup form), operator-approved.
        # Exact hostnames only; passed through without identity, never tested.
        self.support = set(self._list(scope, "support_hosts", parse_exact))
        # Raw TCP to the researcher's own service instances (e.g. a managed DB the program has us
        # create), operator-approved. Exact "host:port" only; served by tcpgate.py, not mitmproxy.
        self.tcp = set(self._list(scope, "tcp_targets", self._tcp))
        self.ports = set(DEFAULT_PORTS)
        self.rps = DEFAULT_RPS
        rules = scope.get("rules")
        rules = {} if rules is None else rules
        if not isinstance(rules, dict):
            self.errors.append("rules: not a mapping")
            rules = {}
        for key in rules:  # a misspelt limit would silently mean the default rate
            near = difflib.get_close_matches(re.sub(r"[^a-z0-9]", "", str(key).lower()), ("ratelimitrps", "ports"), 1, 0.8)
            if near and key not in ("rate_limit_rps", "ports"):
                self.errors.append(f"rules.{key}: unknown key, did you mean rate_limit_rps or ports?")
        try:
            self.ports |= _ports(rules.get("ports", scope.get("ports")))
        except ValueError:
            self.errors.append(f"rules.ports: unparsable {rules.get('ports', scope.get('ports'))!r}")
        rps = rules.get("rate_limit_rps")
        if rps is not None:
            try:
                value = float("nan") if isinstance(rps, bool) else float(rps)
            except (TypeError, ValueError):
                value = float("nan")
            if math.isfinite(value) and value > 0:
                self.rps = value
            else:
                self.errors.append(f"rules.rate_limit_rps: not a positive number: {rps!r}")
        problem = identity_error(identity)
        if problem:
            self.errors.append(f"identity.json: {problem}")
        self.identity = {} if problem else identity
        self.caps: dict[str, dict] = {}
        if self.errors:
            self.disable()
        else:
            self._capabilities(scope.get("capabilities"))

    def disable(self):
        self.in_scope, self.support, self.tcp, self.caps = [], set(), set(), {}

    def _list(self, scope: dict, key: str, parse) -> list:
        raw = scope.get(key)
        if raw is None:
            return []
        if not isinstance(raw, list):
            self.errors.append(f"{key}: not a list: {raw!r}")
            return []
        out = []
        for item in raw:
            try:
                out.append(parse(item))
            except ValueError as e:
                self.errors.append(f"{key}: {item!r}: {e}")
        return out

    def _unknown_keys(self, scope: dict):
        """A misspelt out_of_scope would widen the scope without a word."""
        squash = {re.sub(r"[^a-z0-9]", "", k): k for k in KEYS}
        for key in scope:
            if key in KEYS:
                continue
            near = difflib.get_close_matches(re.sub(r"[^a-z0-9]", "", str(key).lower()), squash, 1, 0.81)
            if near:
                self.errors.append(f"{key}: unknown key, did you mean {squash[near[0]]}?")
            else:
                self.warnings.append(f"{key}: unknown key, ignored")

    @staticmethod
    def _tcp(item) -> str:
        host, _, port = str(item).strip().lower().rpartition(":")
        if not isinstance(item, str) or "*" in host:
            raise ValueError("not an exact host:port")
        return f"{parse_exact(host)}:{_port(port)}"

    def _capabilities(self, raw):
        if raw is None:
            return
        if not isinstance(raw, dict):
            self.warnings.append("capabilities: not a mapping, all off")
            return
        for name, cap in raw.items():
            try:
                if name not in CAPABILITIES:
                    raise ValueError("unknown capability")
                self.caps[name] = self._capability(name, cap)
            except ValueError as e:
                self.warnings.append(f"capabilities.{name}: off: {e}")

    def _capability(self, name: str, cap) -> dict:
        if not isinstance(cap, dict) or cap.get("enabled") is not True:
            raise ValueError("enabled is not the boolean true")
        quote, url, hosts = cap.get("quote"), cap.get("source_url"), cap.get("hosts")
        if not isinstance(quote, str) or len(quote.strip()) < 20:
            raise ValueError("quote must be the policy sentence (20 characters or more)")
        if not isinstance(url, str) or any(c.isspace() for c in url) or not url.startswith("https://") \
                or not urlsplit(url).hostname:
            raise ValueError("source_url must be an https URL")
        if not isinstance(hosts, list) or not hosts:
            raise ValueError("hosts must be a non-empty list")
        names = [parse_exact(h) for h in hosts]
        outside = [h for h in names if not self.score(h)]
        if outside:
            raise ValueError(f"not in scope: {', '.join(outside)}")
        out: dict = {"hosts": names}
        if name == "race_burst":
            top = cap.get("max", RACE_MAX)
            if isinstance(top, bool) or not isinstance(top, int) or top < 2:
                raise ValueError("max must be an integer of 2 or more")
            out["max"] = min(top, RACE_MAX)
        return out

    def excludes(self, host: str, port: int | None = None) -> bool:
        """A whole-host out_of_scope entry (path entries are path_blocked's job)."""
        return any(not e[1] and host_match(e[0], host) and e.port in (None, port) for e in self.out_scope)

    def lists(self, host: str) -> bool:
        return any(host_match(e[0], host) for e in self.in_scope)

    def score(self, host: str, port: int | None = None, path: str | None = None) -> int:
        """0 when not in scope, else how specifically the host matched."""
        if self.excludes(host, port):
            return 0
        variants = None if path is None else path_variants(path)
        if path is not None and variants is None:
            return 0
        best = 0
        for e in self.in_scope:
            if not host_match(e[0], host):
                continue
            if port is not None and port not in ({e.port} if e.port else self.ports):
                continue
            # both readings must be inside: the server may or may not decode
            if variants and e[1] and not all(_path_in(e[1], v) for v in variants[1:]):
                continue
            best = max(best, specificity(e[0]))
        return best

    def path_blocked(self, host: str, path: str, port: int | None = None) -> bool:
        variants = path_variants(path)
        if variants is None:
            return True
        return any(e[1] and host_match(e[0], host) and (port is None or e.port in (None, port))
                   and any(_path_out(e[1], v) for v in variants) for e in self.out_scope)


def excluded(engagements, host: str, port: int | None = None, path: str | None = None) -> bool:
    """out_of_scope of any active engagement wins over every in_scope."""
    return any(e.excludes(host, port) or (path is not None and e.path_blocked(host, path, port))
               for e in engagements)


def pick(engagements, host: str, port: int | None = None, path: str | None = None):
    if excluded(engagements, host, port):
        return None
    best, best_score = None, 0
    for e in engagements:
        s = e.score(host, port, path)
        if s > best_score:
            best, best_score = e, s
    return best


def _oob_tokens(path: Path) -> dict[str, float]:
    """[{"token": "...", "expires": <unix seconds>}]; anything else registers nothing."""
    try:
        rows = json.loads(path.read_text())
        return {r["token"]: _epoch(r["expires"]) for r in rows
                if isinstance(r["token"], str) and re.fullmatch(r"[A-Za-z0-9_-]{16,}", r["token"])}
    except (OSError, ValueError, TypeError, KeyError):
        return {}


def load_engagement(d: Path) -> Engagement | None:
    """None when the engagement is paused."""
    try:
        scope = load_yaml((d / "scope.yaml").read_text())
    except Exception as e:  # any parser error disables this engagement only
        broken = Engagement(d.name, {}, {})
        broken.errors.append(f"scope.yaml: {type(e).__name__}: {' '.join(str(e).split())[:200]}")
        broken.unreadable = True
        return broken
    if isinstance(scope, dict) and str(scope.get("status", "active")).lower() in ("paused", "inactive"):
        return None
    try:
        identity = json.loads((d / "identity.json").read_text())
    except FileNotFoundError:
        identity = None
    except (OSError, ValueError) as e:
        identity = f"unreadable: {e}"
    eng = Engagement(d.name, scope, identity)
    if "oob" in eng.caps:
        eng.oob_tokens = _oob_tokens(d / "oob-tokens.json")
    return eng


def load_active(root: Path) -> list[Engagement]:
    out = []
    active = root / "active"
    for name in sorted(os.listdir(active)) if active.is_dir() else []:
        if name.endswith(".md"):  # the activation log lives next to the links
            continue
        try:
            eng = load_engagement(root / "engagements" / name)
        except Exception as e:  # never let one engagement take the others' rules down
            eng = Engagement(name, {}, {})
            eng.errors.append(f"cannot load: {type(e).__name__}: {e}")
            eng.unreadable = True
        if eng:
            out.append(eng)
    for eng in out:
        for name, cap in list(eng.caps.items()):
            if any(excluded(out, h) for h in cap["hosts"]):
                del eng.caps[name]
                eng.warnings.append(f"capabilities.{name}: off: a host is out of scope in another engagement")
    return out


def keep_exclusions(engagements, kept: dict) -> dict:
    """An engagement with errors or without any entry keeps the out_of_scope last read from it.

    kept: {slug: [[host, path, port], ...]} from earlier loads; returns the new state.
    """
    state = dict(kept)
    for e in engagements:
        rows = [[*entry, entry.port] for entry in e.out_scope]
        if e.errors or not (e.in_scope or e.out_scope):
            for host, path, port in kept.get(e.slug, []):
                if [host, path, port] not in rows:
                    rows.append([host, path, port])
                    e.out_scope.append(Entry(host, path, port))
        state[e.slug] = rows
    return state


def capability_problem(root, slug: str, name: str) -> str:
    """"" when the running enforcer would have capability `name` on for this active engagement, else why not.

    The one validator: tools that need a capability call this instead of reading scope.yaml.
    """
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}", slug):
        return "bad engagement name"
    try:
        eng = next((e for e in load_active(Path(root)) if e.slug == slug), None)
    except Exception as e:
        return f"cannot load active engagements: {type(e).__name__}"
    if eng is None:
        return "engagement is not in active/ or is paused"
    if name in eng.caps:
        return ""
    reasons = eng.errors + [w for w in eng.warnings if w.startswith((f"capabilities.{name}:", "capabilities:"))]
    return "; ".join(reasons) or f"no capabilities.{name} block"


def register_oob_token(engagement_dir, token: str, expires):
    """Add a receiver token to the engagement's oob-tokens.json; expires: unix seconds or ISO 8601."""
    path = Path(engagement_dir) / "oob-tokens.json"
    now = time.time()
    try:
        rows = [r for r in json.loads(path.read_text()) if _epoch(r["expires"]) > now]
    except FileNotFoundError:
        rows = []
    rows.append({"token": token, "expires": _epoch(expires)})
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(rows))
    tmp.replace(path)


def _epoch(value) -> float:
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    return float(value)


def listed_networks(engagements) -> list:
    """IPs and CIDRs in scope: the only non-public addresses a name may resolve to."""
    out = []
    for e in engagements:
        for host, _ in e.in_scope:
            try:
                out.append(ipaddress.ip_network(host))
            except ValueError:
                pass
    return out


# ---------- operator config ----------
def load_operator(path: Path) -> dict:
    """Researcher infrastructure and tuning. Missing or broken means: nothing extra is allowed."""
    cfg: dict = {"platform_hosts": set(), "infra_hosts": set(), "receiver": None, "callback_domains": set(),
                 "distinct_paths": 300, "window_seconds": 600, "budget_per_day": 5000, "warnings": []}
    try:
        data = load_yaml(path.read_text())
        if not isinstance(data, dict):
            raise ValueError("top level is not a mapping")
    except Exception as e:
        cfg["warnings"].append(f"operator config {path}: {type(e).__name__}: no platform or infra hosts")
        return cfg

    def section(key):
        value = data.get(key) or {}
        return value if isinstance(value, dict) else {}

    def names(key, raw):
        for item in raw if isinstance(raw, list) else []:
            try:
                cfg[key].add(parse_exact(item))
            except ValueError as e:
                cfg["warnings"].append(f"operator config {key}: {item!r}: {e}")

    names("platform_hosts", data.get("platform_hosts"))
    names("infra_hosts", data.get("infra_hosts"))
    names("callback_domains", section("oob").get("callback_domains"))
    receiver = section("oob").get("receiver_host")
    if receiver is not None:
        try:
            cfg["receiver"] = parse_exact(receiver)
        except ValueError as e:
            cfg["warnings"].append(f"operator config oob.receiver_host: {receiver!r}: {e}")
    for key in ("distinct_paths", "window_seconds", "budget_per_day"):
        value = section("scanner").get(key, cfg[key])
        if type(value) is int and value > 0:
            cfg[key] = value
        else:
            cfg["warnings"].append(f"operator config scanner.{key}: not a positive integer")
    return cfg
