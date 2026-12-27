#!/usr/bin/env python3
"""Offline tests for tools/hooks: run each hook as the agent host does (JSON on stdin).

  python3 scripts/tests/hooks_test.py
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HOOKS = Path(__file__).resolve().parents[2] / "tools" / "hooks"
SCOPE = """\
in_scope:
  - a.test
  - '*.a.test'
  - app.example.com
out_of_scope:
  - x.a.test
rules:
  rate_limit_rps: 50
"""
CAP = """\
capabilities:
  scanner:
    enabled: true
    quote: "Automated scanning is permitted on this host."
    source_url: https://example.com/policy
    hosts: [app.example.com]
"""
failures = []


def run(hook, command, scope, cwd, **env):
    base = {k: v for k, v in os.environ.items() if not k.startswith(("LEASHED_", "CLAUDE_PROJECT"))}
    base.update(LEASHED_SCOPE=str(scope), LEASHED_SCOPE_ENFORCE="block")
    base.update(env)
    p = subprocess.run([sys.executable, str(HOOKS / hook)], input=json.dumps(
        {"tool_name": "Bash", "tool_input": {"command": command}}),
        capture_output=True, text=True, env=base, cwd=cwd)
    if p.returncode not in (0, 2):
        failures.append(f"{hook} crashed on {command!r}: {p.stderr[-300:]}")
    return p.returncode


def expect(hook, code, commands, scope, cwd, **env):
    for command in commands:
        got = run(hook, command, scope, cwd, **env)
        if got != code:
            failures.append(f"{hook}: {command!r} exit {got}, want {code} ({Path(scope).name})")


with tempfile.TemporaryDirectory() as td:
    scope, capped = Path(td, "plain", "scope.yaml"), Path(td, "capped", "scope.yaml")
    for path, text in ((scope, SCOPE), (capped, SCOPE + CAP)):
        path.parent.mkdir()
        path.write_text(text)
    Path(td, "hosts.txt").write_text("https://app.example.com/\n")
    Path(td, "mixed.txt").write_text("https://app.example.com/\nhttps://a.test/\n")

    # target-guard: audit I12 and I7, plus the same shapes in other spellings
    expect("target-guard.py", 2, [
        "curl a.test/x",
        "curl a.test:8443",
        "for i in 1; do curl https://a.test/x; done",
        "for h in a.test b.a.test; do curl https://$h/x; done",
        "while true; do curl a.test; done",
        "if true; then curl a.test; fi",
        'bash -c "curl https://a.test/x"',
        "sh -lc 'curl a.test/x'",
        "bash -c \"bash -c 'curl a.test'\"",
        "eval 'curl a.test'",
        "nohup curl https://a.test/x",
        "setsid nohup curl a.test &",
        "timeout -s KILL 5 curl a.test",
        "env -u FOO A=1 curl a.test",
        "echo x | xargs -I{} curl a.test/{}",
        "echo a.test | xargs curl",
        "find . -name x -exec curl a.test \\;",
        "H=a.test; curl https://$H/",
        "echo $(curl a.test)",
        "cat <<EOF\n$(curl a.test)\nEOF",
        "(cd /tmp && { curl a.test; })",
        "case x in x) curl a.test;; esac",
        'echo "`curl a.test`"',
        "bash <<'EOF'\ncurl a.test\nEOF",
        "python3 <<EOF\nimport requests; requests.get('https://a.test/')\nEOF",
        "curl a\\\n.test",
        "exec 3<>/dev/tcp/a.test/443",
        "docker run --rm curlimages/curl https://a.test/x # bb-toolbox",
        "docker run --rm --name bb-toolbox curlimages/curl https://a.test/x",
        "docker create curlimages/curl https://a.test/x",
        "docker compose run toolbox curl https://a.test/",
        "docker run --network none --privileged alpine true",
        "docker run --network none -v /var/run/docker.sock:/s alpine true",
        "docker exec -u 1500 bb-toolbox curl --noproxy '*' https://a.test/x",
        "docker exec -u0 bb-toolbox curl --interface eth0 https://a.test/x",
        "docker exec -itu root bb-toolbox bash",
        "docker exec --user=1500 bb-toolbox id",
        "docker exec --privileged bb-toolbox id",
        "docker container exec -u 0 bb-toolbox id",
        "sudo docker --context default exec -u 0 bb-toolbox id",
        'bash -c "docker exec -u 0 bb-toolbox id"',
        "docker exec bb-caido curl https://a.test/",
        "docker exec bb-caido sh -c 'curl https://a.test/'",
        "docker exec bb-toolbox true; curl a.test",
    ], scope, td)
    expect("target-guard.py", 0, [
        "docker exec bb-toolbox curl https://a.test/",
        "docker exec -i -e X=1 -w /work bb-toolbox curl a.test/x",
        "docker exec bb-toolbox sh -c 'for i in 1 2; do curl https://a.test/$i; done'",
        "docker exec -i bb-toolbox python3 - <<'EOF'\nimport requests; requests.get('https://a.test/')\nEOF",
        "docker exec bb-toolbox sort -u /tmp/x",
        "docker ps -a",
        "docker logs bb-toolbox",
        "docker exec bb-caido ls /data",
        "docker run --rm --network none alpine true",
        "playwright-cli -s=x open https://a.test/",
        "grep -r a.test notes.md && curl https://example.org",
        "cat > report.md <<'EOF'\ncurl https://a.test/x\nEOF",
        "git commit -m 'curl https://a.test failed'",
        "echo 'curl a.test/x'",
        "command -v curl",
        "cat <<'EOF'\n$(curl a.test)\nEOF",
        "git log --oneline origin/main..HEAD",
        "docker build -t x . && docker images",
        "python3 tools/dupcheck a.test-notes",
        "curl -o out.json https://example.org/",
    ], scope, td)

    # scope-guard
    expect("scope-guard.py", 2, [
        "curl evil.test/x",
        "curl evil.test:8443",
        "curl user@evil.test/x",
        "bash -c 'curl evil.test/x'",
        "docker exec bb-toolbox curl evil.test:8443",
        "nc evil.test:443",
        "curl x.a.test/y",
    ], scope, td)
    expect("scope-guard.py", 0, [
        "curl a.test/x",
        "curl app.example.com:443/x",
        "curl -o out.d/file.json https://a.test/",
        "ls tools/hooks",
        "docker pull ghcr.io/org/image",
        "python3 ./scripts/x.py",
    ], scope, td)

    # a set but missing scope file blocks, whatever the mode
    gone = Path(td, "gone.yaml")
    for hook, cmd in (("target-guard.py", "curl https://example.org/"),
                      ("scope-guard.py", "curl evil.test/x"),
                      ("budget-guard.py", "curl https://a.test/")):
        expect(hook, 2, [cmd], gone, td, **({"LEASHED_SCOPE_ENFORCE": "warn"}))
        expect(hook, 0, ["ls -la"], gone, td)

    # budget-guard: scanners need the capability for every target
    paced = "nuclei -u https://app.example.com -rl 3"
    expect("budget-guard.py", 2, [
        paced,
        "docker exec bb-toolbox nuclei -u https://a.test",
        'docker exec bb-toolbox sh -c "ffuf -u https://a.test/FUZZ -w w.txt"',
        "curl --request DELETE https://a.test/1",
        "curl --request=DELETE https://a.test/1",
        "curl -sXDELETE https://a.test/1",
        "bash -c 'curl \"-X\" \"DELETE\" https://a.test/1'",
        "docker exec bb-toolbox sh -c 'h\"\"ydra -l a a.test ssh'",
    ], scope, td)
    expect("budget-guard.py", 0, [
        paced,
        "docker exec bb-toolbox " + paced,
        'docker exec bb-toolbox sh -c "ffuf -u https://app.example.com/FUZZ -w words.txt -rate 3"',
        "nuclei -l hosts.txt -rl 3",
        "nuclei -version",
        "docker exec bb-toolbox which ffuf",
        "nmap -p 80,443 --max-rate 3 app.example.com -oN scan.nmap",
        "ffuf -u https://app.example.com/FUZZ -w /usr/share/w.txt -mc 200,301 -e .php,.bak -rate 3",
        "sqlmap -u 'https://app.example.com/?id=1' -p id --delay 0.5",
        "nuclei -u app.example.com -H 'X-Forwarded-For: 127.0.0.1' -rl 3 -o out.json",
        "curl --request GET https://a.test/",
    ], capped, td)
    expect("budget-guard.py", 2, [
        "nuclei -u https://a.test -rl 3",
        "nuclei -u app.example.com,a.test -rl 3",
        "nuclei -u https://app.example.com -u https://a.test -rl 3",
        "nuclei -l mixed.txt -rl 3",
        "nuclei -u https://app.example.com -l missing.txt -rl 3",
        "docker exec bb-toolbox nuclei -u https://app.example.com -l hosts.txt -rl 3",
        "nuclei -u $T -rl 3",
        "echo a.test | xargs -I{} nuclei -u {} -rl 3",
        "nuclei -u https://app.example.com",
        "docker exec bb-toolbox nuclei -u https://app.example.com",
        "python3 /opt/sqlmap/sqlmap.py -u https://a.test/?q=1 --delay 1",
        paced + "; nuclei -u https://app.example.com",
        "nuclei -u https://app.example.com -tags dos -rl 3",
        "hydra -l a app.example.com ssh",
    ], capped, td)

    for label, bad in (
            ("enabled string", CAP.replace("enabled: true", 'enabled: "true"')),
            ("short quote", CAP.replace("Automated scanning is permitted on this host.", "ok")),
            ("http source", CAP.replace("https://example.com", "http://example.com")),
            ("wildcard host", CAP.replace("[app.example.com]", "['*.example.com']")),
            ("host out of scope", CAP.replace("[app.example.com]", "[app.example.com, evil.test]")),
            ("not a mapping", "capabilities: [scanner]\n")):
        p = Path(td, "plain", "bad.yaml")
        p.write_text(SCOPE + bad)
        if run("budget-guard.py", paced, p, td) != 2:
            failures.append(f"capability accepted with {label}")

    # the validated form the enforcer writes to active-scope.yaml
    union = Path(td, "plain", "active-scope.yaml")
    union.write_text(json.dumps({
        "active": ["demo"], "in_scope": ["app.example.com"], "rules": {"rate_limit_rps": 5},
        "capabilities": {"demo": {"scanner": {"hosts": ["app.example.com"]}}}}))
    expect("budget-guard.py", 0, [paced], union, td)

    # an out_of_scope path never takes its host out of scope; the whole-host spellings still do
    paths = Path(td, "plain", "paths.yaml")
    paths.write_text(SCOPE.replace("  - x.a.test\n", "  - x.a.test\n  - a.test/admin\n"
                                   "  - 'https://b.a.test:443/x/*'\n  - app.example.com/internal/*\n"
                                   "  - 'y.a.test/*'\n  - z.a.test/\n") + CAP)
    direct = ["curl https://a.test/x", "curl https://a.test/admin", "curl b.a.test/x", "curl app.example.com/"]
    toolbox = ["docker exec bb-toolbox " + c for c in direct]
    expect("target-guard.py", 2, direct, paths, td)
    expect("target-guard.py", 0, toolbox + ["curl y.a.test/", "curl z.a.test/"], paths, td)
    expect("scope-guard.py", 0, direct + toolbox, paths, td)
    expect("scope-guard.py", 2, ["curl y.a.test/", "curl z.a.test/", "curl x.a.test/"], paths, td)
    expect("budget-guard.py", 0, [paced], paths, td)

    # a CIDR entry covers the whole block, in both lists
    nets = Path(td, "plain", "nets.yaml")
    nets.write_text("in_scope:\n  - 203.0.113.0/24\nout_of_scope:\n  - 203.0.113.128/25\n")
    expect("target-guard.py", 2, ["curl http://203.0.113.5/", "curl 203.0.113.127"], nets, td)
    expect("scope-guard.py", 0, ["curl http://203.0.113.5/"], nets, td)
    expect("scope-guard.py", 2, ["curl http://203.0.113.200/", "curl 198.51.100.1"], nets, td)

    # bypasses that need the shell reader
    expect("target-guard.py", 2, [
        'bash -o pipefail -c "curl https://a.test"',
        "bash -eo pipefail -c 'curl a.test'",
        "bash -c -o errexit 'curl a.test'",
        "function f { curl https://a.test; }; f",
        "function f() { curl a.test; }; f",
        "echo 'curl https://a.test/x' | bash",
        "echo 'curl a.test' | sudo sh",
        "printf 'cd /tmp\\ncurl a.test\\n' | sh",
        "echo 'curl a.test' | bash -s -- x",
        "cat <<'EOF' | bash\ncurl a.test\nEOF",
        "echo \"import requests; requests.get('https://a.test/')\" | python3",
        "echo 'curl a.test' | docker exec -i bb-caido sh",
        "git clone https://a.test/x.git",
        "git -C /tmp clone git@a.test:org/x.git",
        "git ls-remote https://a.test/x.git",
        "D=docker; $D exec -u 0 bb-toolbox id",
        '"$DOCKER" container exec --privileged bb-toolbox id',
        "nsenter -t 1 -n curl https://a.test",
        "systemd-run --user --scope -p X=1 curl a.test",
        "systemd-run --unit u --pipe curl a.test",
        "script -qc 'curl a.test' /dev/null",
        "script /dev/null --command='curl a.test'",
        "unshare -rn curl a.test",
        "unshare --map-root-user -- curl a.test",
        "busybox wget https://a.test/x",
    ], scope, td)
    expect("target-guard.py", 0, [
        "git clone https://example.org/x.git",
        "git clone git@example.org:org/x.git",
        "git status",
        "git log --grep a.test",
        "git commit -m 'clone https://a.test'",
        "git push origin HEAD:main",
        "echo '{\"host\": \"a.test\"}' | jq .",
        "echo 'curl a.test' | tee notes.txt",
        "echo 'curl a.test' || bash",
        "echo https://a.test/ | curl -d @- https://example.org/",
        "function f { ls; }; f",
        "echo 'curl a.test' | docker exec -i bb-toolbox bash",
        "D=docker; $D exec bb-toolbox curl https://a.test/",
        "bash -o pipefail -c 'ls a.test'",
    ], scope, td)

    # budget-guard: other spellings of DELETE, and the rate flag that wins is the last one
    expect("budget-guard.py", 2, [
        "wget --method=DELETE https://a.test/1",
        "wget --method delete https://a.test/1",
        "http DELETE https://a.test/1",
        "xh delete a.test/1",
        "docker exec bb-toolbox https --verify no DELETE a.test/1",
        "python3 -c \"import requests; requests.delete('https://a.test/1')\"",
        "python3 <<EOF\nimport httpx\nhttpx.request('DELETE', 'https://a.test/1')\nEOF",
        "echo \"requests.delete('https://a.test/1')\" | python3",
        paced + " -rl 500",
        paced + " -rate-limit=500",
    ], capped, td)
    expect("budget-guard.py", 0, [
        "nuclei -u https://app.example.com -rl 500 -rl 3",
        "wget --method=GET https://a.test/1",
        "http GET https://a.test/1 q==delete",
        "grep -rn 'requests.delete(' src/",
        "echo http delete",
    ], capped, td)

    # an unreadable hook event: nothing is checked, one line says so, no traceback
    for hook in ("target-guard.py", "scope-guard.py", "budget-guard.py"):
        for raw in ("null", "[]", "not json", "", '{"tool_input": []}', '{"tool_input": "curl a.test"}'):
            p = subprocess.run([sys.executable, str(HOOKS / hook)], input=raw, capture_output=True,
                               text=True, cwd=td)
            if p.returncode != 0 or "Traceback" in p.stderr or "nothing checked" not in p.stderr:
                failures.append(f"{hook}: event {raw!r} exit {p.returncode}: {p.stderr[-200:]!r}")

for f in failures:
    print("FAIL", f, file=sys.stderr)
print(f"hooks tests: {len(failures)} failure(s)")
sys.exit(1 if failures else 0)
