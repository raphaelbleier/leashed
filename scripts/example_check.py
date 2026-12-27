#!/usr/bin/env python3
"""Check the example engagement against the enforcer's scope logic and the hooks. Exit 1 on failure."""
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "engagement-example"
sys.path.insert(0, str(ROOT / "tools" / "enforcer"))
import enforcer  # noqa: E402

fails = []


def want(ok, msg):
    print(("ok   " if ok else "FAIL ") + msg)
    if not ok:
        fails.append(msg)


# enforcer: build an active/ + engagements/ tree around the example and ask pick() per host
tmp = Path(tempfile.mkdtemp())
try:
    (tmp / "active").mkdir()
    (tmp / "engagements").mkdir()
    shutil.copytree(EX, tmp / "engagements" / "engagement-example")
    os.symlink(tmp / "engagements" / "engagement-example", tmp / "active" / "engagement-example")
    act = enforcer.load_active(tmp)
    want([e.slug for e in act] == ["engagement-example"], "enforcer loads the active example engagement")
    for host, expect in [("app.example.com", True), ("x.api.example.com", True), ("admin.app.example.com", False),
                         ("evil.test", False)]:
        want(bool(enforcer.pick(act, host)) is expect, f"enforcer scope: {host} {'allowed' if expect else 'denied'}")
    hdr = {}
    names = enforcer.apply_identity(hdr, act[0].identity if hasattr(act[0], "identity") else json.loads(
        (EX / "identity.json").read_text()))
    want("X-Bug-Bounty" in hdr, "enforcer forces the identity header")
finally:
    shutil.rmtree(tmp, ignore_errors=True)


def hook(script, cmd):
    env = dict(os.environ, LEASHED_SCOPE=str(EX / "scope.yaml"))
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "hooks" / script), "--check", cmd],
                         capture_output=True, text=True, env=env, check=True).stdout
    return json.loads(out)


want(hook("scope-guard.py", "curl https://app.example.com/")["offenders"] == [], "scope-guard: in-scope host passes")
want(hook("scope-guard.py", "curl https://evil.test/")["offenders"] == ["evil.test"], "scope-guard: out-of-scope host flagged")
want(hook("budget-guard.py", "curl -X DELETE https://app.example.com/a")["action"] == "block", "budget-guard: DELETE refused")
want(hook("budget-guard.py", "sqlmap -u https://app.example.com/?a=1 --dump")["action"] == "block", "budget-guard: sqlmap --dump refused")
# submit gate: the example is complete, only its dates are old, so restamp a copy
gtmp = Path(tempfile.mkdtemp())
try:
    f = gtmp / "ex-001"
    shutil.copytree(EX / "findings" / "ex-001", f)
    today = datetime.date.today().isoformat()
    for name in ("finding.yaml", "dupcheck.txt"):
        p = f / name
        p.write_text(re.sub(r"(?m)^((?:dupcheck_date|repro_date|date): ).*$", rf"\g<1>{today}", p.read_text()))
    lint = [sys.executable, str(ROOT / "tools" / "finding-lint"), "--gate", str(f)]
    out = subprocess.run(lint, capture_output=True, text=True)
    want(out.returncode == 0, "finding-lint --gate: example passes with current dates " + out.stdout.strip())
    (f / "gate.yaml").unlink()
    want(subprocess.run(lint, capture_output=True).returncode == 1, "finding-lint --gate: refused without gate.yaml")
finally:
    shutil.rmtree(gtmp, ignore_errors=True)

sys.exit(1 if fails else 0)
