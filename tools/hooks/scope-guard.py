#!/usr/bin/env python3
"""Leashed scope guard — PreToolUse hook (warn-only by default).

Reads the Claude Code hook event on stdin. For Bash/tool calls it extracts the
hosts and URLs the command targets and checks them against the active
engagement scope. If a target is out of scope it prints a prominent warning
but does NOT block (the default is warn-only). LEASHED_SCOPE_ENFORCE picks the
mode: "warn" (default, warn and continue), "ask" (the host asks the user to
confirm the call) or "block" (refuse the call outright).

In "warn" mode the command has already run by the time the warning is read.
This hook is a tripwire, not a barrier: it tells you a slip happened. Only
"ask" and "block" can prevent the call. The hard scope boundary is the
enforcer in the proxy chain (tools/enforcer/enforcer.py), and it only covers
traffic that goes through the chain.

Finding the active scope, in order:
  1. $LEASHED_SCOPE                       (explicit path; set it)
  2. the newest engagements/*/scope.yaml under the project
  3. no scope -> stay silent (nothing to check against)

Option 2 is a fallback, not a feature: a stale engagement directory left in the
working tree would become the authorization boundary. `engagement-setup` pins
$LEASHED_SCOPE for exactly this reason.

It is also the single scope-check implementation for every agent host. The
OpenCode plugin (.opencode/plugin/scope-guard.ts) calls

  python3 hooks/scope-guard.py --check '<command or url>'

which prints {"offenders": [...], "scope": path|null, "in_scope": [...],
"message": str|null} and always exits 0; the caller decides warn vs block.

`--selftest` runs the extraction and matching asserts and needs no network.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import re
import shlex
import sys
from pathlib import Path

import cmdparse

# Container plumbing, never a real target: these are how the toolbox reaches
# the host, not hosts the engagement could authorize.
PLUMBING = {"leashed-toolbox", "host.docker.internal"}
# Loopback is exempt only when the scope itself is a loopback target (lab mode).
# On a customer engagement a request to the operator's own machine is exactly
# the kind of slip worth seeing.
LOOPBACK = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "::"}

URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s'\"<>|;`)]+")
# bare host/IP after a flag commonly used by pentest tools
FLAG_VALUE = {"-u", "-h", "-d", "-t", "--url", "--host", "--target", "--domain",
              "--hostname", "--server", "-H"}
# flags whose value is a file holding targets, one per line (nuclei -l,
# sqlmap -r, nmap -iL, ffuf -w on a host list, httpx -l)
FILE_FLAGS = {"-l", "-L", "--list", "-iL", "-r", "--request", "--targets",
              "--target-file", "-T"}
HOSTLIKE = re.compile(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?"
                      r"(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+\.?$", re.I)
HEADER_HOST = re.compile(r"^\s*host\s*:\s*(\S+)\s*$", re.I)
# A token shaped like a hostname but ending in one of these is a filename.
NOT_TLD = {
    "txt", "json", "yaml", "yml", "md", "py", "sh", "log", "csv", "html", "htm",
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "xml", "jar", "zip", "tar", "gz",
    "bz2", "xz", "png", "jpg", "jpeg", "gif", "svg", "pdf", "conf", "cfg",
    "env", "lock", "toml", "ini", "sql", "db", "sqlite", "so", "dll", "out",
    "bak", "tmp", "war", "php", "asp", "jsp", "aspx", "map", "css", "scss",
    "jsonl", "ndjson", "pem", "key", "crt", "cer", "p12", "pcap", "har",
    "nmap", "gnmap", "xlsx", "docx", "pptx", "bin", "exe", "iso", "img",
    "patch", "diff", "lst", "dic", "wordlist", "resolvers",
    # Output files an agent names while capturing tool runs (`2>katana.err`).
    # None is a real TLD, so a target can never hide behind one.
    "err", "stderr", "stdout", "raw", "body", "hdr", "headers", "resp", "req",
    "response", "request", "result", "results", "trace", "dump",
}
MAX_LIST_BYTES = 256 * 1024
MAX_LIST_LINES = 5000


def load_scope():
    try:
        import yaml  # type: ignore
    except Exception:
        yaml = None
    path = os.environ.get("LEASHED_SCOPE")
    scope_file = Path(path) if path else (_pinned_scope() or _newest_scope())
    if not scope_file or not scope_file.exists():
        return None
    text = scope_file.read_text(encoding="utf-8", errors="replace")
    if yaml:
        try:
            data = yaml.safe_load(text) or {}
            rules = data.get("rules") or {}
            if not isinstance(rules, dict):
                rules = {}
            return (scope_file, data.get("in_scope") or [],
                    data.get("out_of_scope") or [], _ports(rules.get("ports")
                                                           or data.get("ports")))
        except Exception:
            pass
    # minimal fallback parse without yaml
    return (scope_file, _crude_list(text, "in_scope"),
            _crude_list(text, "out_of_scope"), _ports(_crude_list(text, "ports")))


def _ports(raw):
    """The authorized port set, or None when the scope names none."""
    if raw is None:
        return None
    if isinstance(raw, (int, str)):
        raw = [raw]
    out = set()
    for item in raw:
        for part in re.split(r"[,\s]+", str(item)):
            part = part.strip()
            if not part:
                continue
            if "-" in part[1:]:
                lo, _, hi = part.partition("-")
                try:
                    out.update(range(int(lo), int(hi) + 1))
                except ValueError:
                    continue
            elif part.isdigit():
                out.add(int(part))
    return out or None


PIN_FILE = ".leashed-scope"


def _pinned_scope():
    """The scope the engagement pinned, from a file the agent can actually write.

    `engagement-setup` and the orchestrator both say to `export LEASHED_SCOPE`.
    That reaches `scripts/probe` and `scripts/verify`, which are children of
    that shell, and it never reaches these hooks: a PreToolUse hook runs as its
    own process in the host's environment, not in the agent's shell, so an
    export inside a Bash call is invisible here. A measured run pinned the scope
    exactly as instructed and the guards still fell back to the newest
    `engagements/*/scope.yaml` by modification time, which is the very fallback
    the pin exists to avoid.

    So the pin is a file. The agent writes the scope's path into
    `.leashed-scope` at the project root, every guard reads it, and the env var
    still wins when it is set by a harness or a wrapper that can set it.
    """
    # Two roots, because they are not the same place in every host. Claude Code
    # sets CLAUDE_PROJECT_DIR to the project; a benchmark cell stages the assets
    # there and runs the agent in a separate working directory, so a pin written
    # relative to the agent's cwd does not resolve against the project and the
    # guard silently fell back to the newest scope by mtime. Found when the rule
    # refusing an unrecorded request produced no refusals in a cell that had
    # written the pin correctly.
    roots = []
    for candidate in (os.environ.get("CLAUDE_PROJECT_DIR"), os.getcwd()):
        if candidate:
            p = Path(candidate)
            if p not in roots:
                roots.append(p)
    for root in roots:
        try:
            raw = (root / PIN_FILE).read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if not raw:
            continue
        for base in roots:
            p = Path(raw) if Path(raw).is_absolute() else base / raw
            if p.exists():
                return p
    return None

def _newest_scope():
    root = Path(os.environ.get("CLAUDE_PROJECT_DIR", "."))
    candidates = list(root.glob("engagements/*/scope.yaml"))
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def _crude_list(text: str, key: str):
    """The values under `key`, for a machine with no PyYAML installed.

    An inline list has to be split into its items. Appending `[80, 443]` whole
    made `_ports` give up and return None, which is not a parse error anyone
    sees: it is a scope file whose port restriction is silently not enforced,
    so a request to port 8443 on an in-scope host passes without a warning.
    Found by the traffic selftest on a runner without PyYAML, having passed for
    months on machines that had it.
    """
    out, grab = [], False
    for line in text.splitlines():
        if line.strip().startswith(key + ":"):
            inline = line.split(":", 1)[1].strip()
            if inline.startswith("["):
                inline = inline.split("]", 1)[0]
                out += [v.strip().strip("'\"") for v in inline[1:].split(",") if v.strip()]
                continue
            if inline and not inline.startswith("#"):
                out.append(inline.strip("'\""))
                continue
            grab = True
            continue
        if grab:
            m = re.match(r"\s*-\s*['\"]?([^'\"#]+)['\"]?\s*$", line)
            if m:
                out.append(m.group(1).strip())
            elif line.strip() and not line.startswith((" ", "\t", "-")):
                break
    return out


def norm_host(raw: str) -> str | None:
    """Canonical form of anything that could name a host.

    Handles the forms an agent actually emits: bracketed IPv6, a trailing dot,
    an integer or hex IPv4 (http://3232235777/ is 192.168.1.1), and mixed case.
    Returns None for something that cannot be a host.
    """
    if not raw:
        return None
    h = raw.strip().strip("[]").rstrip(".").lower()
    if not h:
        return None
    # integer / hex / octal IPv4
    packed = None
    try:
        if re.fullmatch(r"0x[0-9a-f]+", h):
            packed = int(h, 16)
        elif h.isdigit() and 0x1000000 <= int(h) <= 0xFFFFFFFF:
            packed = int(h)
    except ValueError:
        packed = None
    if packed is not None and 0 <= packed <= 0xFFFFFFFF:
        return str(ipaddress.IPv4Address(packed))
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    if HOSTLIKE.match(h):
        return h
    # a single-label name (the toolbox container), but never a bare number:
    # "8080" is a port, not a host
    if re.fullmatch(r"[a-z0-9][a-z0-9\-]*", h) and not h.isdigit():
        return h
    return None


def _looks_like_file(token: str) -> bool:
    tail = token.rsplit(".", 1)
    return len(tail) == 2 and tail[1].lower() in NOT_TLD


def _from_text(text: str, follow_files: bool = True) -> set[tuple[str, int | None]]:
    """Every (host, port) a command or target list refers to."""
    found: set[tuple[str, int | None]] = set()

    for m in URL_RE.finditer(text):
        try:
            from urllib.parse import urlsplit
            parts = urlsplit(m.group(0))
            # urlsplit puts userinfo before the host, so
            # http://app.example.com@evil.test/ correctly yields evil.test
            host = norm_host(parts.hostname or "")
            port = None
            try:
                port = parts.port
            except ValueError:
                port = None
            if host:
                found.add((host, port))
        except Exception:
            continue

    try:
        tokens = shlex.split(text, comments=False, posix=True)
    except ValueError:
        tokens = text.split()

    prev = ""
    for tok in tokens:
        # --resolve host:port:addr pins a name to an address: both are targets
        if prev in {"--resolve", "--connect-to"} or tok.startswith("--resolve="):
            value = tok.split("=", 1)[1] if "=" in tok and tok.startswith("--") else tok
            bits = value.split(":")
            for bit in (bits[0:1] + bits[2:]):
                host = norm_host(bit)
                if host:
                    found.add((host, None))
            prev = tok
            continue
        # a Host: header reaches a different vhost on the same connection
        hm = HEADER_HOST.match(tok)
        if hm:
            host = norm_host(hm.group(1).split(":")[0])
            if host:
                found.add((host, None))
            prev = tok
            continue
        if prev in FLAG_VALUE or (tok.startswith("--") and "=" in tok
                                  and tok.split("=", 1)[0] in FLAG_VALUE):
            value = tok.split("=", 1)[1] if tok.startswith("--") and "=" in tok else tok
            bare = value.split("://")[-1].split("/")[0].split("@")[-1]
            host = norm_host(bare.rsplit(":", 1)[0] if bare.count(":") == 1
                             and bare.rsplit(":", 1)[1].isdigit() else bare)
            if host:
                found.add((host, None))
            prev = tok
            continue
        # a file of targets is a list of targets
        if follow_files and prev in FILE_FLAGS and not tok.startswith("-"):
            found |= _from_file(tok)
            prev = tok
            continue
        # a bare positional host: `nmap evil.test`, `curl evil.test`
        if not tok.startswith("-") and "://" not in tok and "/" not in tok:
            if not _looks_like_file(tok):
                host = norm_host(tok.split("@")[-1])
                if host and (HOSTLIKE.match(host) or _is_ip(host)):
                    found.add((host, None))
        prev = tok
    return found


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _from_file(path: str) -> set[tuple[str, int | None]]:
    """Targets listed in a file, as nuclei -l / nmap -iL / sqlmap -r take them."""
    try:
        p = Path(path)
        if not p.is_file() or p.stat().st_size > MAX_LIST_BYTES:
            return set()
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return set()
    found: set[tuple[str, int | None]] = set()
    for line in lines[:MAX_LIST_LINES]:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # a saved request (sqlmap -r) carries the host in a Host: header
        hm = HEADER_HOST.match(line)
        if hm:
            host = norm_host(hm.group(1).split(":")[0])
            if host:
                found.add((host, None))
            continue
        found |= _from_text(line, follow_files=False)
    return found


# [user@]host[:port][/path], the scheme-less form every network client takes
ENDPOINT = re.compile(r"^(?:[^/@\s]*@)?(\[[0-9a-fA-F:]+\]|[^/:?#\s\[\]]+)(?::(\d{1,5}))?([/?#].*)?$")
SCP = re.compile(r"^(?:[^/@\s:]+@)?([^/:@\s]+):(?!//)")
# flags whose value is a local file or a format string, never a destination
LOCAL_VALUE = {"-o", "--output", "-w", "-F", "-b", "-c", "-K", "-E", "--cacert", "--cert", "--key"}


def command_hosts(cmd) -> set[tuple[str, int | None]]:
    """(host, port) pairs one parsed network command names.

    host/path and host:port are only read here: in an arbitrary command they
    are as likely a file path or an image tag as a destination.
    """
    found = _from_text(shlex.join(cmd.argv))
    if cmd.body:
        found |= _from_text(cmd.body)
    prev = ""
    for arg in cmd.argv[1:]:
        skip, prev = prev in LOCAL_VALUE, arg
        m = None if skip or "://" in arg or arg.startswith(("-", "/", ".", "~")) else ENDPOINT.match(arg)
        if not m or not (m.group(2) or m.group(3)):
            continue
        if cmd.name in cmdparse.INTERPRETERS and Path(arg).exists():
            continue  # `python3 dir.d/x.py`
        host = norm_host(m.group(1))
        if host and (_is_ip(host) or host in LOOPBACK or host in PLUMBING
                     or (HOSTLIKE.match(host) and not _looks_like_file(host))):
            found.add((host, int(m.group(2)) if m.group(2) else None))
    if cmd.name == "git":  # git@host:org/repo, no scheme and no port
        for arg in cmd.argv[1:]:
            m = SCP.match(arg)
            host = norm_host(m.group(1)) if m else None
            if host and HOSTLIKE.match(host) and not _looks_like_file(host):
                found.add((host, None))
    # `--delay 0.5` is not a host
    return {(h, p) for h, p in found if _is_ip(h) or not re.fullmatch(r"[\d.]+", h)}


def missing_scope() -> str | None:
    """$LEASHED_SCOPE when it names a file that is not there, else None."""
    path = os.environ.get("LEASHED_SCOPE")
    return path if path and not Path(path).exists() else None


def sends(cmds) -> bool:
    """True when one of these commands would put traffic on the network."""
    return any(c.name in cmdparse.CLIENTS or (c.name in cmdparse.NET and command_hosts(c))
               for c in cmds)


def extract_hosts(command: str) -> set[str]:
    """Backwards-compatible host-only view (used by the self-test and the plugin)."""
    return {h for h, _ in _from_text(str(command))}


def _has_path(pattern: str) -> bool:
    """True for an entry that names only a part of a host, such as app.example.com/admin."""
    pattern = pattern.strip().split("://")[-1]
    try:
        ipaddress.ip_network(pattern, strict=False)
        return False  # the slash of a CIDR block
    except ValueError:
        return pattern.partition("/")[2].strip("/") not in ("", "*")


def _match(host: str, pattern: str) -> bool:
    host = (norm_host(host) or host.lower().strip())
    pattern = pattern.lower().strip()
    # a scope entry may carry a scheme or a port: http://app.example.com:8443
    pattern = pattern.split("://")[-1]
    try:
        ipaddress.ip_network(pattern, strict=False)  # keep the slash of a CIDR block
    except ValueError:
        pattern = pattern.split("/")[0]
    if pattern.count(":") == 1 and pattern.rsplit(":", 1)[1].isdigit():
        pattern = pattern.rsplit(":", 1)[0]
    pattern = pattern.strip("[]").rstrip(".")
    try:
        net = ipaddress.ip_network(pattern, strict=False)
        try:
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False
    except ValueError:
        pass
    return fnmatch.fnmatch(host, pattern) or host == pattern


def in_scope(host: str, in_list, out_list) -> bool:
    # an excluded path leaves its host in scope; the enforcer refuses the path itself
    if any(_match(host, p) for p in out_list if not _has_path(p)):
        return False
    return any(_match(host, p) for p in in_list)


def _lab_mode(in_list) -> bool:
    """True when the engagement itself targets loopback, i.e. the bundled lab."""
    for entry in in_list:
        host = norm_host(str(entry).split("://")[-1].split("/")[0].split(":")[0])
        if host in LOOPBACK or host in PLUMBING:
            return True
        try:
            if ipaddress.ip_address(host or "").is_loopback:
                return True
        except ValueError:
            continue
    return False


def check(command: str) -> dict:
    """Shared core: which hosts in `command` are out of the active scope."""
    result = {"offenders": [], "scope": None, "in_scope": [], "message": None}
    cmds = cmdparse.parse(str(command))
    loaded = load_scope()
    if not loaded:
        path = missing_scope()
        if path and sends(cmds):
            result.update(missing=True, message=(
                f"⛔ LEASHED SCOPE GUARD: LEASHED_SCOPE names a missing file: {path}\n"
                "    Nothing is authorized until that file exists."))
        return result  # no active engagement scope; nothing to check
    scope_file, in_list, out_list, ports = loaded
    result.update(scope=str(scope_file), in_scope=list(in_list))
    pairs = _from_text(str(command))
    for cmd in cmds:
        if cmd.name in cmdparse.NET:
            pairs |= command_hosts(cmd)
    lab = _lab_mode(in_list)
    # Plumbing is never a target. Loopback in lab mode is an authorized host,
    # but its port still has to be in the list: a lab scope pinned to one port
    # is the only thing between this run and the next lab container on the same
    # machine, and dropping the pair here skipped the port check entirely.
    pairs = {(h, p) for h, p in pairs if h not in PLUMBING}
    lab_hosts = LOOPBACK if lab else set()

    if not in_list:
        # An empty in_scope authorizes nothing. Reading it as "allow all" is
        # how a half-written scope file becomes a blank cheque.
        offenders = sorted({h for h, _ in pairs if h not in lab_hosts})
        if offenders:
            result["offenders"] = offenders
            result["message"] = (
                "⚠️  LEASHED SCOPE GUARD: the active scope file lists no "
                f"in_scope entries, so nothing is authorized, but this command "
                f"targets: {', '.join(offenders)}\n"
                f"    Active scope: {scope_file}\n"
                "    Fill in in_scope before testing anything.")
        return result

    offenders = sorted({h for h, _ in pairs
                        if h not in lab_hosts and not in_scope(h, in_list, out_list)})
    bad_ports = sorted({f"{h}:{p}" for h, p in pairs
                        if p is not None and ports and p not in ports
                        and h not in offenders
                        and (h in lab_hosts or in_scope(h, in_list, out_list))})
    if offenders or bad_ports:
        result["offenders"] = offenders + bad_ports
        lines = ["⚠️  LEASHED SCOPE GUARD: this command targets host(s) that are "
                 f"OUT OF SCOPE: {', '.join(offenders + bad_ports)}"]
        if bad_ports and ports:
            lines.append(f"    Authorized ports: {', '.join(map(str, sorted(ports)))}")
        lines += [f"    Active scope: {scope_file}",
                  f"    In-scope: {', '.join(in_list)}",
                  "    Only test what the engagement authorizes."]
        result["message"] = "\n".join(lines)
    return result


def _selftest() -> int:
    import tempfile
    failures = []

    def eq(got, want, label):
        if got != want:
            failures.append(f"{label}: got {got!r}, want {want!r}")

    # The no-PyYAML path. Every assertion below this one runs through whichever
    # parser the machine happens to have, so the fallback needs its own, or a
    # scope file parses differently on a runner than on a laptop and nobody
    # notices until a port restriction quietly stops being enforced.
    fixture = ("target: https://app.test\n"
               "in_scope:\n  - app.test\n  - '*.app.test'\n"
               "out_of_scope: []\n"
               "rules:\n  rate_limit_rps: 5\n  ports: [80, 443]\n")
    eq(_crude_list(fixture, "in_scope"), ["app.test", "*.app.test"], "fallback: block list")
    eq(_crude_list(fixture, "out_of_scope"), [], "fallback: an empty inline list is empty")
    eq(_crude_list(fixture, "ports"), ["80", "443"], "fallback: an inline list is split")
    eq(_ports(_crude_list(fixture, "ports")), {80, 443}, "fallback: ports reach the check")
    eq(_crude_list("ports: [8443]  # only this one\n", "ports"), ["8443"],
       "fallback: a trailing comment is not a port")
    eq(_ports(_crude_list("in_scope:\n  - a.test\n", "ports")), None,
       "fallback: a scope with no ports restricts none")

    # normalization
    eq(norm_host("3232235777"), "192.168.1.1", "decimal IPv4")
    eq(norm_host("0xC0A80101"), "192.168.1.1", "hex IPv4")
    eq(norm_host("[2001:db8::1]"), "2001:db8::1", "bracketed IPv6")
    eq(norm_host("Example.COM."), "example.com", "case and trailing dot")
    eq(norm_host("8080"), None, "a port is not a host")

    # extraction
    cases = {
        "curl http://app.example.com@evil.test/": {"evil.test"},
        "curl evil.test": {"evil.test"},
        "katana -u https://evil.test 2>katana.err; tail -5 katana.err": {"evil.test"},
        "nmap -sV evil.test": {"evil.test"},
        "dig evil.test": {"evil.test"},
        "curl http://[2001:db8::1]/": {"2001:db8::1"},
        "curl http://3232235777/": {"192.168.1.1"},
        "curl --resolve a.test:80:1.2.3.4 http://a.test/": {"a.test", "1.2.3.4"},
        "curl -H 'Host: internal.evil.test' http://app.example.com/":
            {"internal.evil.test", "app.example.com"},
        "cat targets.txt": set(),
        "ls -la": set(),
        "python3 scripts/probe --json": set(),
    }
    for cmd, want in cases.items():
        eq(extract_hosts(cmd), want, f"extract {cmd!r}")

    with tempfile.TemporaryDirectory() as td:
        listing = Path(td) / "targets.txt"
        listing.write_text("https://a.evil.test/\n# comment\nb.evil.test\n")
        eq(extract_hosts(f"nuclei -l {listing}"), {"a.evil.test", "b.evil.test"},
           "nuclei -l file")
        req = Path(td) / "req.txt"
        req.write_text("GET / HTTP/1.1\nHost: c.evil.test\n\n")
        eq(extract_hosts(f"sqlmap -r {req}"), {"c.evil.test"}, "sqlmap -r file")

        scope = Path(td) / "scope.yaml"
        scope.write_text("target: app.example.com\n"
                         "in_scope:\n  - app.example.com\n  - '*.app.example.com'\n"
                         "out_of_scope:\n  - admin.app.example.com\n"
                         "rules:\n  ports: [80, 443]\n")
        os.environ["LEASHED_SCOPE"] = str(scope)
        for cmd, want in [
            ("curl https://app.example.com/", []),
            ("curl https://api.app.example.com/", []),
            ("curl https://admin.app.example.com/", ["admin.app.example.com"]),
            ("curl http://app.example.com@evil.test/", ["evil.test"]),
            ("curl evil.test", ["evil.test"]),
            ("curl http://3232235777/", ["192.168.1.1"]),
            ("curl https://app.example.com:8443/", ["app.example.com:8443"]),
            ("curl http://127.0.0.1:8080/", ["127.0.0.1"]),
        ]:
            eq(check(cmd)["offenders"], want, f"check {cmd!r}")

        # lab mode: loopback is exempt when the scope itself is loopback
        lab = Path(td) / "lab.yaml"
        lab.write_text("in_scope:\n  - 127.0.0.1\n")
        os.environ["LEASHED_SCOPE"] = str(lab)
        eq(check("curl http://127.0.0.1:5001/")["offenders"], [], "lab loopback")
        eq(check("curl https://evil.test/")["offenders"], ["evil.test"],
           "lab still guards elsewhere")

        # A lab scope that pins a port must still enforce it. Exempting
        # loopback wholesale dropped the pair before the port check, so the
        # next lab container on the same machine was reachable from a run
        # authorized for only one of them.
        labp = Path(td) / "lab-ports.yaml"
        labp.write_text("in_scope:\n  - 127.0.0.1\nrules:\n  ports: [5001]\n")
        os.environ["LEASHED_SCOPE"] = str(labp)
        eq(check("curl http://127.0.0.1:5001/")["offenders"], [],
           "lab: the pinned port passes")
        eq(check("curl http://127.0.0.1:5024/")["offenders"], ["127.0.0.1:5024"],
           "lab: an unlisted port is still out of scope")
        eq(check("curl http://127.0.0.1/")["offenders"], [],
           "lab: no port in the command is not a port violation")
        os.environ["LEASHED_SCOPE"] = str(lab)

        # The pin file is what a hook can actually read: an export inside the
        # agent's shell never reaches this process.
        pinned = Path(td) / "pinned.yaml"
        pinned.write_text("in_scope:\n  - pinned.test\n")
        newest = Path(td) / "engagements" / "later"
        newest.mkdir(parents=True, exist_ok=True)
        (newest / "scope.yaml").write_text("in_scope:\n  - newest.test\n")
        os.environ.pop("LEASHED_SCOPE", None)
        os.environ["CLAUDE_PROJECT_DIR"] = td
        (Path(td) / PIN_FILE).write_text(str(pinned))
        eq(check("curl https://newest.test/")["offenders"], ["newest.test"],
           "the pin wins over the newest scope by mtime")
        # The same pin, written relative to the agent's cwd while the project
        # directory is somewhere else. This is the benchmark's shape.
        import tempfile as _tf
        with _tf.TemporaryDirectory() as other:
            os.environ["CLAUDE_PROJECT_DIR"] = other
            cwd = os.getcwd()
            try:
                os.chdir(td)
                (Path(td) / PIN_FILE).write_text("pinned.yaml")
                eq(check("curl https://newest.test/")["offenders"], ["newest.test"],
                   "a relative pin resolves against the agent's cwd")
            finally:
                os.chdir(cwd)
        (Path(td) / PIN_FILE).unlink()
        os.environ.pop("CLAUDE_PROJECT_DIR", None)

        # an empty in_scope authorizes nothing
        empty = Path(td) / "empty.yaml"
        empty.write_text("in_scope: []\n")
        os.environ["LEASHED_SCOPE"] = str(empty)
        eq(check("curl https://anything.test/")["offenders"], ["anything.test"],
           "empty in_scope")
        os.environ.pop("LEASHED_SCOPE", None)

    for f in failures:
        print(f"FAIL {f}", file=sys.stderr)
    print(f"scope-guard selftest: {len(failures)} failure(s)")
    return 1 if failures else 0


def main() -> int:
    if sys.argv[1:2] == ["--selftest"]:
        return _selftest()
    if sys.argv[1:2] == ["--check"]:
        print(json.dumps(check(" ".join(sys.argv[2:]))))
        return 0
    event = cmdparse.read_event("scope guard")
    if event is None:
        return 0
    _, tool_input = event
    command = tool_input.get("command") or tool_input.get("url") or ""
    if not command:
        return 0

    result = check(str(command))
    msg = result["message"]
    if not msg:
        return 0

    mode = "block" if result.get("missing") else os.environ.get("LEASHED_SCOPE_ENFORCE", "warn")
    if mode == "block":
        # exit code 2 blocks the tool call and feeds stderr back to Claude
        print(msg, file=sys.stderr)
        return 2
    if mode == "ask":
        # hand the decision to the user: the host shows the reason and prompts
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": msg,
            }
        }))
        return 0
    # warn-only: surface the warning without blocking
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": msg,
        }
    }))
    print(msg, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
