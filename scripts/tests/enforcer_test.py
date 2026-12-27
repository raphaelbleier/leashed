#!/usr/bin/env python3
"""Offline enforcer tests. Needs docker and the images docker-compose.yml names; no network.

    python3 scripts/tests/enforcer_test.py [TestName...]

Real mitmproxy flows run in mitmproxy/mitmproxy:12.3.1 (enforcer_flows.py); the egress firewall
rules of docker-compose.yml run in the tun2socks image against a dummy tun0.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAMES = {
    "127.0.0.3": ["a.test", "b.a.test", "t.a.test", "w.a.test", "admin.a.test", "other.test", "x.caido.io",
                  "hackerone.com", "cdn.example.net", "oob.example.com"] + [f"r{i}.a.test" for i in range(12)],
    "127.0.0.2": ["evil.test", "x.hackerone.com", "x.okta.com"],
    "127.0.0.9": ["rebind.a.test"],
}


def docker(name, image, args, extra=(), env=None):
    cmd = ["docker", "run", "--rm", "--network", "none", "--name", f"lh-test-{name}-{os.getpid()}", *extra,
           "-v", f"{ROOT}:/repo:ro", "-e", "PYTHONDONTWRITEBYTECODE=1", "--entrypoint", args[0], image, *args[1:]]
    return subprocess.run(cmd, env=env).returncode


def firewall():
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "./engagements:/bb/engagements:ro" in compose.split("\n  toolbox:")[1], "toolbox can write scope files"
    assert "ignore_hosts" not in compose
    block = re.search(r"EXTRA_COMMANDS: >-\n(.*?)\n    sysctls:", compose, re.S).group(1)
    rules = " ".join(line.strip() for line in block.splitlines())
    script = f"""set -e
ip link add tun0 type dummy; ip addr add 198.18.0.1/15 dev tun0; ip link set tun0 up; ip link set lo up
ip route add default dev tun0
{rules}
adduser -D -u 996 c
# packets caido (uid 996) got through an owner rule when it tried host $1 port 53
probe() {{ iptables-nft -Z OUTPUT; su -s /bin/sh -c "nc -w 1 $1 53 </dev/null" c >/dev/null 2>&1 || true
  iptables-nft -L OUTPUT -v -n | awk '/ACCEPT/ && /UID match 996/ {{n += $1}} END {{print n + 0}}'; }}
out=$(probe 203.0.113.9); echo "other:53 accepted=$out"; [ "$out" = 0 ]
for r in 1.1.1.1 9.9.9.9; do out=$(probe $r); echo "$r:53 accepted=$out"; [ "$out" != 0 ]; done
"""
    image = re.search(r"image: (xjasonlyu/tun2socks:\S+)", compose).group(1)
    return docker("fw", image, ["sh", "-c", script], extra=["--cap-add", "NET_ADMIN"])


def main():
    hosts = [f"--add-host={name}:{ip}" for ip, names in NAMES.items() for name in names]
    failed = docker("flows", "mitmproxy/mitmproxy:12.3.1",
                    ["python3", "/repo/scripts/tests/enforcer_flows.py", *sys.argv[1:]], extra=hosts)
    print("firewall rules:", flush=True)
    failed |= firewall()
    print("enforcer tests", "FAILED" if failed else "passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
