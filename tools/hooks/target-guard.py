#!/usr/bin/env python3
"""PreToolUse (Bash, WebFetch): target traffic must go through the proxy chain.

Blocks (exit 2) a WebFetch to an in-scope host, a network client started on the
host itself with an in-scope host as argument, and every docker route around the
toolbox. Allowed routes: `docker exec ... bb-toolbox ...` as the image's own
user (proxied to Caido) and `playwright-cli` (proxied by
.playwright/cli.config.json). Commands are read by cmdparse.py, hosts are
matched by scope-guard.py against $LEASHED_SCOPE (set by tools/claude-shell.sh).

ponytail: a script file that talks to the target (`python3 x.py`) only trips
this when the host is on its command line; the real wall is the enforcer plus
a host firewall for the agent user.
"""
import importlib.util
import re
import sys
from pathlib import Path

import cmdparse

spec = importlib.util.spec_from_file_location("sg", Path(__file__).with_name("scope-guard.py"))
sg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sg)

DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/([^/\s'\"]+)/")


def docker_refusal(cmds) -> str | None:
    """Why a docker invocation leaves the toolbox boundary, or None."""
    for cmd in cmds:
        if cmd.docker:
            sub, flags = cmd.docker
            if sub == "exec":
                if cmdparse.USER_FLAGS & flags.keys():
                    return "`docker exec` with -u/--user/--privileged switches away from the confined user"
            elif (flags.get("--network", flags.get("--net")) != "none"
                  or {"--privileged", "--cap-add", "--pid", "--device"} & flags.keys()
                  or any("docker.sock" in word for word in cmd.argv)):
                return f"`docker {sub}` starts a container outside the proxy chain (only --network none is allowed)"
        elif cmd.box and cmd.box != cmdparse.TOOLBOX and cmd.name in cmdparse.NET | cmdparse.SHELLS:
            return f"`{cmd.name}` in container {cmd.box!r} leaves by another route than {cmdparse.TOOLBOX}"
    return None


def targets(hosts, scope) -> list[str]:
    _, in_list, out_list, _ = scope
    return sorted(h for h in hosts if sg.in_scope(h, in_list, out_list))


def offending(tool: str, text: str, scope) -> list[str]:
    if tool == "WebFetch":
        return targets(sg.extract_hosts(text), scope)
    cmds = cmdparse.parse(text)
    hosts = set(DEV_TCP.findall(text))
    for cmd in cmds:
        unknown = cmd.name.startswith("$")
        if cmd.box is not None or not (unknown or cmd.name in cmdparse.NET):
            continue
        hosts |= {h for h, _ in sg.command_hosts(cmd)}
        if unknown or cmd.dynamic:  # the host may come from anywhere in the call
            hosts |= sg.extract_hosts(re.sub(r"[=;'\"]", " ", text))
            for other in cmds:
                hosts |= {h for h, _ in sg.command_hosts(other)}
    return targets(hosts, scope)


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
        assert offending("Bash", "for i in 1; do curl a.test:8443/x; done", scope) == ["a.test"]
        assert docker_refusal(cmdparse.parse("docker exec -itu 0 bb-toolbox id"))
        assert docker_refusal(cmdparse.parse("docker exec bb-toolbox sort -u x")) is None
        print("target-guard selftest ok")
        return 0
    event = cmdparse.read_event("target guard")
    if event is None:
        return 0
    tool, ti = event
    text = str(ti.get("command") or ti.get("url") or "")
    cmds = [] if tool == "WebFetch" else cmdparse.parse(text)
    why = docker_refusal(cmds)
    if why:
        print(f"BLOCKED: {why}. Use `docker exec bb-toolbox ...` as the image's own user.", file=sys.stderr)
        return 2
    scope = sg.load_scope()
    if not scope:
        path = sg.missing_scope()
        if path and (tool == "WebFetch" or sg.sends(cmds)):
            print(f"BLOCKED: LEASHED_SCOPE names a missing file: {path}", file=sys.stderr)
            return 2
        return 0
    hosts = offending(tool, text, scope)
    if hosts:
        print(f"BLOCKED: {', '.join(hosts)} is a target; target traffic must go through the proxy chain. "
              "Use `docker exec bb-toolbox curl ...` (Caido -> enforcer -> VPN) or playwright-cli, "
              "and run PoC scripts inside bb-toolbox.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
