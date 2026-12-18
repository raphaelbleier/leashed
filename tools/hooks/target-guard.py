#!/usr/bin/env python3
"""PreToolUse (Bash, WebFetch): target traffic must go through the proxy chain.

Blocks (exit 2) a WebFetch to an in-scope host, and a Bash segment that starts
a network client on the host itself with an in-scope host as argument. Allowed
routes: `docker exec ... bb-toolbox ...` (proxied to Caido) and `playwright-cli`
(proxied by .playwright/cli.config.json). Host matching reuses scope-guard.py
against $LEASHED_SCOPE (set by tools/claude-shell.sh).

ponytail: a script file that talks to the target (`python3 x.py`) only trips
this when the host is on its command line; the real wall is the enforcer plus
a host firewall for the agent user.
"""
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("sg", Path(__file__).with_name("scope-guard.py"))
sg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sg)

NET = {"curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "nmap", "ffuf", "nuclei",
       "httpx", "katana", "sqlmap", "dalfox", "gobuster", "feroxbuster", "openssl", "ssh",
       "telnet", "python", "python3", "node", "deno", "bun", "chromium", "google-chrome",
       "firefox", "ws", "websocat", "grpcurl", "hey", "ab", "wrk"}
SPLIT = re.compile(r"\|\||&&|[;|\n&]|\$\(|`")
ROUTED = re.compile(r"^(docker\s+exec\b.*\bbb-toolbox\b|playwright-cli\b)")


def targets(text: str, scope) -> list[str]:
    _, in_list, out_list, _ = scope
    return sorted(h for h in sg.extract_hosts(text) if sg.in_scope(h, in_list, out_list))


def offending(tool: str, text: str, scope) -> list[str]:
    if tool == "WebFetch":
        return targets(text, scope)
    bad = []
    for seg in SPLIT.split(text):
        seg = seg.strip().lstrip("({ ")
        words = seg.split()
        while words and re.match(r"^\w+=", words[0]):  # FOO=bar curl ...
            words.pop(0)
        if not words or ROUTED.match(" ".join(words)):
            continue
        if os.path.basename(words[0]) in NET or words[0] in ("sudo", "env", "timeout", "proxychains4"):
            bad += targets(seg, scope)
    return sorted(set(bad))


def main() -> int:
    if sys.argv[1:2] == ["--selftest"]:
        scope = (None, ["*.a.test", "a.test"], ["x.a.test"], [])
        assert offending("Bash", "curl https://a.test/x", scope) == ["a.test"]
        assert offending("Bash", "docker exec -i bb-toolbox curl https://a.test/", scope) == []
        assert offending("Bash", "docker exec bb-toolbox true; wget b.a.test", scope) == ["b.a.test"]
        assert offending("Bash", "playwright-cli -s=x open https://a.test/", scope) == []
        assert offending("Bash", "grep a.test notes.md && curl https://example.org", scope) == []
        assert offending("Bash", "X=1 python3 poc.py https://a.test", scope) == ["a.test"]
        assert offending("Bash", "curl https://x.a.test", scope) == []  # out of scope: scope-guard's job
        assert offending("WebFetch", "https://a.test/docs", scope) == ["a.test"]
        print("target-guard selftest ok")
        return 0
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return 0
    scope = sg.load_scope()
    if not scope:
        return 0
    ti = event.get("tool_input") or {}
    hosts = offending(event.get("tool_name", ""), str(ti.get("command") or ti.get("url") or ""), scope)
    if hosts:
        print(f"BLOCKED: {', '.join(hosts)} is a target; target traffic must go through the proxy chain. "
              "Use `docker exec bb-toolbox curl ...` (Caido -> enforcer -> VPN) or playwright-cli, "
              "and run PoC scripts inside bb-toolbox.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
