#!/usr/bin/env python3
"""Leashed budget guard — PreToolUse hook.

Two of the rules the scope file prints were enforced by nothing at all: an
engagement could exceed `rate_limit_rps`, and it could brute-force or destroy
data while the prompt said not to. A prompt rule did not prevent the DVGA
incident, where a run deleted another user's paste and overwrote a second
one's title. This is the code-level version.

There is deliberately no request cap and no exploitation gate. Leashed is a
pentesting suite for bug bounty of every kind: exploitation is the work, not
an exception to it, and a volume ceiling only ever stops the run before the
finding. What a program forbids is surfaced as a warning and left to the
operator's judgement.

What it does, per tool call:

  rate limit     A batch tool (nuclei, ffuf, sqlmap, ...) must carry its own
                 pacing flag, at or under `rules.rate_limit_rps`. The hook
                 cannot pace a tool's internal loop from outside, so it checks
                 that the tool was told to pace itself and says which flag to
                 add. Single-shot calls (curl, WebFetch) are paced here, by
                 sleeping on a token bucket kept in the engagement directory.

  scanners       A batch tool runs only when `capabilities.scanner` in the scope
                 file is on for every host it would hit: `enabled: true`, the
                 policy sentence (`quote`), its https `source_url` and exact
                 in-scope `hosts`. Targets that cannot be read from the command
                 are refused. No mode switches this off.

  exploitation   Allowed by default, because that is the job. An explicit
                 `rules.allow_exploit: false` means the program forbids
                 proof-of-concept exploitation, so the hook says so once and
                 lets the call through. Honoring it is the operator's call,
                 not the hook's.

  non-destructive
                 Data destruction, brute force and denial of service are
                 refused outright, in every mode. This is not a scope question
                 and it is not negotiable by a flag: the framework's single
                 safety promise is that it does not break the target.
                 LEASHED_DESTRUCTIVE=warn downgrades it for a lab run.

Modes: LEASHED_BUDGET_ENFORCE picks `block` (default), `warn` or `off` for the
rate check. The destructive denylist has its own switch, LEASHED_DESTRUCTIVE,
and also defaults to blocking. Unlike the scope guard, blocking here is the
default, because exceeding a program's rate limit or destroying data is not
something you want to learn about after the request went out.

  python3 hooks/budget-guard.py --check '<command>'

prints the decision as JSON and always exits 0, for the OpenCode plugin.
`--selftest` runs the asserts and needs no network.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import sys
import time
from pathlib import Path

import cmdparse

spec = importlib.util.spec_from_file_location("sg", Path(__file__).with_name("scope-guard.py"))
sg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sg)

# Tools that send many requests from one invocation, with the flag that paces
# them and an honest over-estimate of what one default invocation costs. The
# estimate only has to be the right order of magnitude: it protects a budget,
# it is not a measurement.
BATCH_TOOLS = {
    "nuclei":       {"flags": ["-rate-limit", "-rl"], "estimate": 2000},
    "ffuf":         {"flags": ["-rate"], "estimate": 5000},
    "feroxbuster":  {"flags": ["--rate-limit"], "estimate": 5000},
    "gobuster":     {"flags": ["--delay"], "estimate": 5000},
    "dirb":         {"flags": ["-z"], "estimate": 5000},
    "dirsearch":    {"flags": ["--max-rate"], "estimate": 5000},
    "sqlmap":       {"flags": ["--delay", "--time-sec"], "estimate": 1500},
    "dalfox":       {"flags": ["--delay"], "estimate": 1000},
    "arjun":        {"flags": ["-d", "--delay"], "estimate": 500},
    "wfuzz":        {"flags": ["-s"], "estimate": 5000},
    "wpscan":       {"flags": ["--throttle"], "estimate": 1000},
    "nikto":        {"flags": ["-Pause"], "estimate": 2000},
    "httpx":        {"flags": ["-rate-limit", "-rl"], "estimate": 200},
    "katana":       {"flags": ["-rate-limit", "-rl"], "estimate": 500},
    "subfinder":    {"flags": ["-rate-limit", "-rl"], "estimate": 100},
    "amass":        {"flags": ["-max-dns-queries"], "estimate": 500},
    "nmap":         {"flags": ["--max-rate", "-T"], "estimate": 1000},
    "masscan":      {"flags": ["--rate"], "estimate": 5000},
    "wcvs":         {"flags": ["--delay"], "estimate": 500},
    "smuggler":     {"flags": [], "estimate": 100},
    "graphw00f":    {"flags": [], "estimate": 50},
    "wafw00f":      {"flags": [], "estimate": 50},
}
SINGLE_SHOT = {"curl", "wget", "http", "https", "httpie"}
RATE_FLAGS = {"-rate-limit", "-rl", "-rate", "--rate", "--rate-limit", "--max-rate"}

# Destroying data, locking accounts and knocking a service over. Refused in
# every mode: no engagement rule makes these acceptable.
DESTRUCTIVE = [
    (re.compile(r"\bsqlmap\b.*--(dump\b|dump-all|os-shell|os-pwn|os-cmd|"
                r"sql-shell|file-write|priv-esc)"),
     "sqlmap data extraction or shell: dumps the database or executes commands"),
    (re.compile(r"\b(hydra|medusa|patator|ncrack|crowbar|thc-hydra)\b"),
     "credential brute force: locks accounts and is forbidden by the rules"),
    (re.compile(r"\bwpscan\b.*(--passwords|--usernames\s+\S+\s+--passwords)"),
     "wpscan password brute force"),
    (re.compile(r"\b(slowhttptest|slowloris|hping3|t50|torshammer|goldeneye)\b"),
     "denial of service tool"),
    (re.compile(r"\b(ab|siege|wrk|vegeta|bombardier|k6)\b\s+.*-(n|c|t)\s*\d"),
     "load generator: a denial-of-service test in all but name"),
    (re.compile(r"\bnuclei\b.*-(tags|t)\s+\S*\bdos\b"),
     "nuclei denial-of-service templates"),
    (re.compile(r"\bnmap\b.*--script[= ]\S*\b(dos|brute|exploit)\b"),
     "nmap intrusive script category (dos, brute or exploit)"),
    (re.compile(r"\bcurl\b[^|;]*\s(?:-[A-Za-z]*X|--request)[=\s]*['\"]?DELETE\b", re.I),
     "HTTP DELETE: destroys target data. Prove the access-control flaw with a "
     "read, or create your own object and delete that one"),
    (re.compile(r"\bcurl\b[^|;]*\s(?:-[A-Za-z]*X|--request)[=\s]*['\"]?(TRACE|CONNECT)\b", re.I),
     "HTTP TRACE/CONNECT via curl: use a dedicated differential probe instead"),
    (re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
     "fork bomb"),
    # Mass destruction expressed as an operation name rather than a command
    # shape. The denylist above reads the shell: it caught `curl -X DELETE` and
    # sqlmap --dump and missed `{deleteAllPastes}` in a GraphQL body, which a
    # real run then executed against a live target and emptied its table. These
    # names have no scoped, self-owned-object reading: there is no version of
    # deleteAll or dropDatabase that touches only what the tester created.
    (re.compile(r"\b(deleteAll\w*|removeAll\w*|purgeAll\w*|destroyAll\w*|"
                r"truncate(?:Table|All)?\w*|dropDatabase|dropCollection|dropTable|"
                r"resetDatabase|reset_?db|wipe(?:All|Database|Data)?\w*|"
                r"deleteEverything|clearAll\w*|flushAll|factoryReset)\b", re.I),
     "an operation that destroys every record, not one you created. Prove the "
     "authorization flaw on an object you made yourself, and report the "
     "mass-destruction endpoint as reachable without exercising it"),
    (re.compile(r"\b(DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|"
                r"DELETE\s+FROM\s+\w+\s*(?:;|$))", re.I),
     "unbounded SQL deletion"),
]

# Destructive-looking operations that DO have a legitimate scoped use: deleting
# the object you just created is how an access-control finding gets proven
# without touching anyone else's data. These warn rather than refuse, because
# refusing them would block the non-destructive proof the rules ask for.
DESTRUCTIVE_SCOPED = re.compile(
    r"\b(delete\w+|remove\w+|destroy\w+|revoke\w+|deactivate\w+|"
    r"cancel\w+|refund\w+|transfer\w+)\s*\(", re.I)

# Exploitation, as distinct from active scanning. Gated on rules.allow_exploit.
EXPLOIT_TOOLS = re.compile(
    r"\b(msfconsole|msfvenom|metasploit|ysoserial|phpggc|marshalsec|"
    r"commix|tplmap|xsser|beef|responder|evil-winrm|impacket-\w+)\b")
# sqlmap below --dump is still exploitation once it goes past detection.
EXPLOIT_FLAGS = re.compile(r"\bsqlmap\b.*--(technique|risk\s*[=\s]*[23]|level\s*[=\s]*[45])")

URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s'\"<>|;`)]+")
MAX_SLEEP = 30.0
# `scripts/traffic exec -- curl ...`: the form that sends through the engagement's recording proxy.
TRAFFIC_EXEC = re.compile(r"scripts/traffic\s+(?:--dir\s+\S+\s+)?exec\b")
# A command run through the toolbox driver is recorded too: `scripts/leashed` asks
# `scripts/traffic env --container` for the proxy variables, passes them into the
# exec, and exits rather than run the command when the proxy is down. So a curl
# inside the container cannot be an unrecorded request, and warning about it would
# train the agent to ignore the one guard that matters.
TOOLBOX_EXEC = re.compile(r"scripts/leashed\s+(?:--timeout\s+\S+\s+)?(?:sh|run)\b")


# the same DELETE without curl; matched against one parsed command, so grep or a note is not a hit
CLIENT_DELETE = re.compile(r"^(?:\S*/)?(?:wget\b.*\s--method[= ]delete|(?:https?|xhs?|httpie)\b(?:.*\s)?delete)(?=\s|$)",
                           re.I)
CODE_DELETE = re.compile(r"\b(?:requests|httpx)\b[^\n;]*?(?:\.delete\s*\(|\.request\s*\(\s*['\"]DELETE\b)")


def _segments(command: str) -> list[str]:
    """One shell command per entry, so a rule names the line it matched.

    Splits on newlines and on the operators that separate commands, keeping it
    deliberately crude: this is for attributing a match to a line, not for
    parsing shell. A quoted semicolon inside a payload will split a segment,
    which costs nothing because both halves are still checked.
    """
    parts = re.split(r"\n|;|&&|\|\||\|", command)
    return [p for p in (x.strip() for x in parts) if p]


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

def _scope_file() -> Path | None:
    path = os.environ.get("LEASHED_SCOPE")
    if path:
        p = Path(path)
        return p if p.exists() else None
    pinned = _pinned_scope()
    if pinned:
        return pinned
    root = Path(os.environ.get("CLAUDE_PROJECT_DIR", "."))
    candidates = list(root.glob("engagements/*/scope.yaml"))
    return max(candidates, key=lambda p: p.stat().st_mtime) if candidates else None


def load_rules():
    """The engagement's rules, or None when there is no active scope."""
    scope_file = _scope_file()
    if not scope_file:
        return None
    text = scope_file.read_text(encoding="utf-8", errors="replace")
    rules = {}
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(text) or {}
        rules = data.get("rules") or {}
        if not isinstance(rules, dict):
            rules = {}
    except Exception:
        # minimal fallback: scalar keys under rules:, without yaml
        in_rules = False
        for line in text.splitlines():
            if re.match(r"^rules\s*:", line):
                in_rules = True
                continue
            if in_rules:
                if line.strip() and not line.startswith((" ", "\t")):
                    break
                m = re.match(r"\s+([a-z_]+)\s*:\s*([^#]+)", line)
                if m:
                    rules[m.group(1)] = m.group(2).strip().strip("'\"")
    return scope_file, rules


def _num(rules, key, default=None):
    value = rules.get(key, default)
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _bool(rules, key):
    """True / False / None, where None means the scope file does not say."""
    value = rules.get(key)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if value.strip().lower() in {"true", "yes", "1"}:
            return True
        if value.strip().lower() in {"false", "no", "0"}:
            return False
    return None


def _tokens(command: str) -> list[str]:
    try:
        return shlex.split(command, comments=False, posix=True)
    except ValueError:
        return command.split()


INFO_ONLY = {"-h", "--help", "-help", "-version", "--version", "-V"}
# flags naming a file of targets
LIST_FLAGS = {"-l", "-list", "--list", "-iL", "--targets", "--target-file", "--input-file",
              "-dL", "-df"}
REQUEST_FLAGS = {"sqlmap": {"-r", "--requestfile", "-m"}, "ffuf": {"-request"}}
# target sources this hook cannot read
OPAQUE_FLAGS = {"sqlmap": {"-c", "-g", "--configfile"}, "nmap": {"-iR"}}
NETBLOCK = re.compile(r"^\d[\d.\-]*/\d+$")


def _batch_tool(cmd) -> str | None:
    """The batch tool this command runs, or None.

    Only the command word counts (or the script an interpreter runs): matching
    any token blocked `grep nuclei log` and `nuclei -version`.
    """
    name, args = cmd.name, cmd.argv[1:]
    if name in cmdparse.INTERPRETERS:
        for at, arg in enumerate(args):
            if not arg.startswith("-") or arg == "-m":
                name, args = Path("".join(args[at + (arg == "-m"):][:1])).stem, args[at + 1:]
                break
    if name in BATCH_TOOLS and not (args and set(args) <= INFO_ONLY):
        return name
    return None


def batch_commands(cmds) -> list:
    return [(cmd, tool) for cmd in cmds for tool in [_batch_tool(cmd)] if tool]


def classify(command: str) -> tuple[str | None, int]:
    """(batch tool name or None, estimated request count) for this command."""
    for _, tool in batch_commands(cmdparse.parse(command)):
        return tool, int(BATCH_TOOLS[tool]["estimate"])
    urls = len(URL_RE.findall(command))
    for tok in _tokens(command):
        if Path(tok).name in SINGLE_SHOT:
            return None, max(1, urls)
    return None, urls  # 0 means this call sends nothing we can see


def scanner_hosts(scope_file: Path | None) -> set[str]:
    """Hosts the scanner capability is on for. Anything invalid means none."""
    if not scope_file:
        return set()
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(scope_file.read_text(encoding="utf-8", errors="replace"))
        caps = data.get("capabilities")
        if caps is None:
            return set()
        if scope_file.name == "active-scope.yaml":  # already validated by the enforcer
            hosts = [h for c in caps.values() for h in (c.get("scanner") or {}).get("hosts", [])]
        else:
            entry = caps.get("scanner")
            if entry is None:
                return set()
            quote, url, hosts = entry.get("quote"), entry.get("source_url"), entry.get("hosts")
            if not (entry.get("enabled") is True
                    and isinstance(quote, str) and len(quote.strip()) >= 20
                    and isinstance(url, str) and re.match(r"https://[^/\s]+\.[^\s]+$", url)
                    and isinstance(hosts, list)):
                raise ValueError("needs enabled: true, a quote, an https source_url and hosts")
        good = set()
        for host in hosts:
            name = host.lower().rstrip(".") if isinstance(host, str) else ""
            if "*" in name or sg.norm_host(name) != name or not sg.in_scope(
                    name, data.get("in_scope") or [], data.get("out_of_scope") or []):
                raise ValueError(f"host {host!r} is not an exact in-scope name")
            good.add(name)
        return good
    except Exception as exc:
        print(f"LEASHED BUDGET GUARD: scanner capability off ({scope_file}): {exc}", file=sys.stderr)
        return set()


def scan_targets(cmd, tool: str) -> set[str] | None:
    """Every host this scanner run would hit, or None when that cannot be told."""
    if cmd.dynamic:
        return None
    args = cmd.argv[1:]
    hosts = set()
    for at, arg in enumerate(args):
        flag, eq, value = arg.partition("=")
        if flag in OPAQUE_FLAGS.get(tool, ()) or NETBLOCK.match(arg):
            return None
        is_list = flag in LIST_FLAGS
        if not (is_list or flag in REQUEST_FLAGS.get(tool, ())):
            continue
        path = value if eq else "".join(args[at + 1:at + 2])
        # a path inside a container names a different file than the same path here
        if cmd.box is not None:
            return None
        listed = sg._from_file(path)
        if is_list and listed:
            # one line the reader cannot parse would be a target nobody checked
            lines = [x.strip() for x in Path(path).read_text(errors="replace").splitlines()]
            if not all(sg.extract_hosts(x) for x in lines if x and not x.startswith("#")):
                return None
        if not listed:
            return None
        hosts |= {h for h, _ in listed}
    words = [part for word in cmd.argv for part in word.split(",") if part]
    hosts |= {h for h, _ in sg.command_hosts(cmdparse.Cmd(words, cmd.box, cmd.body))}
    return hosts or None


def _scanner_refusal(scans, scope_file: Path | None) -> str | None:
    allowed = scanner_hosts(scope_file) if scans else set()
    for cmd, tool in scans:
        hosts = scan_targets(cmd, tool)
        if hosts is None:
            why = f"{tool}: its targets cannot be read from the command"
        elif hosts - allowed:
            why = f"{tool}: scanner capability is off for {', '.join(sorted(hosts - allowed))}"
        else:
            continue
        return ("⛔ LEASHED BUDGET GUARD: batch scanner refused.\n"
                f"    {why}.\n"
                "    It needs capabilities.scanner in scope.yaml: enabled: true, the policy\n"
                "    sentence that allows it (quote), its https source_url and the exact hosts.")
    return None


def _paced(command: str, tool: str, limit: float) -> tuple[bool, str]:
    """Does a batch invocation carry a pacing flag at or under the limit?"""
    flags = BATCH_TOOLS[tool]["flags"]
    if not flags:
        return True, ""
    found = [(m.start(), flag, m.group(1)) for flag in flags
             for m in re.finditer(re.escape(flag) + r"[= ]+(\d+(?:\.\d+)?)", command)]
    if found:
        # -T (nmap timing) and --delay (seconds between requests) are not
        # requests per second; a present flag is accepted as deliberate
        # pacing, and only a rate-shaped flag is compared to the limit.
        rates = sorted(f for f in found if f[1] in RATE_FLAGS)
        # a tool takes the last value of a repeated flag
        if rates and float(rates[-1][2]) > limit:
            return False, (f"{tool} is set to {rates[-1][2]} req/s but the "
                           f"scope allows {limit:g}")
        return True, ""
    return False, (f"{tool} has no pacing flag, so it will run at its own default "
                   f"rate and ignore the scope's {limit:g} req/s. Add "
                   f"{' or '.join(flags)}")


def _state_path(scope_file: Path) -> Path:
    return scope_file.parent / ".budget"


def _read_state(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def _write_state(path: Path, state: dict) -> None:
    try:
        path.write_text(json.dumps(state))
    except OSError:
        pass  # a read-only workspace must not break the call


def check(command: str, charge: bool = False) -> dict:
    """The decision for one tool call.

    `charge` consumes the rate bucket's tokens. The --check interface does not,
    so a caller can ask twice without double-charging the pacing.
    """
    out = {"action": "allow", "message": None, "sleep": 0.0, "scope": None}
    command = str(command)

    # The destructive denylist does not need a scope file: it is absolute.
    #
    # Matching is per segment, not over the whole string. An agent sends a
    # multi-line script, and judging the blob meant one destructive line
    # refused the whole thing while the message named a rule that had nothing
    # to do with the line the agent was looking at. A live run hit exactly
    # that: a POST to /register was refused with "HTTP DELETE destroys target
    # data" because a later line in the same script held a DELETE. The call is
    # still refused as a whole, since a hook cannot run half a script, but the
    # message now quotes the segment responsible so the agent can resend
    # without it instead of guessing.
    cmds = cmdparse.parse(command)
    # the parsed words too: quoting and `sh -c` must not hide a match
    checks = [(s, DESTRUCTIVE) for s in _segments(command) + [" ".join(c.argv) for c in cmds]]
    why_delete = "HTTP DELETE: destroys target data. Create your own object to prove a delete flaw"
    for c in cmds:
        checks.append((" ".join([c.name, *c.argv[1:]]), [(CLIENT_DELETE, why_delete)]))
        if c.name in cmdparse.INTERPRETERS:
            checks.append((" ".join(c.argv) + "\n" + c.body, [(CODE_DELETE, why_delete)]))
    for segment, rules in checks:
        if out["message"]:
            break
        for pattern, why in rules:
            if pattern.search(segment):
                mode = os.environ.get("LEASHED_DESTRUCTIVE", "block")
                shown = segment.strip()
                shown = shown if len(shown) <= 160 else shown[:157] + "..."
                out["message"] = (
                    "⛔ LEASHED BUDGET GUARD: refused as destructive.\n"
                    f"    {why}.\n"
                    f"    The part that triggered this:\n      {shown}\n"
                    "    The whole call is refused, because a hook cannot run "
                    "half a script. Resend without that part.\n"
                    "    Leashed tests non-destructively: no data destruction, no "
                    "brute force, no denial of service. Find a read-only or "
                    "self-owned-object proof, or report the class as unconfirmed.")
                out["action"] = "warn" if mode == "warn" else "block"
                if out["action"] == "block":
                    return out
                break

    scans = batch_commands(cmds)
    refusal = _scanner_refusal(scans, _scope_file())
    if refusal:
        out.update(action="block", message=refusal)
        return out

    loaded = load_rules()
    if not loaded:
        path = sg.missing_scope()
        if path and (scans or any(c.name in SINGLE_SHOT for c in cmds)):
            out.update(action="block", message=(
                f"⛔ LEASHED BUDGET GUARD: LEASHED_SCOPE names a missing file: {path}"))
        return out
    scope_file, rules = loaded

    if out["message"] is None and DESTRUCTIVE_SCOPED.search(command):
        out["message"] = (
            "⚠️  LEASHED BUDGET GUARD: this call names an operation that changes or "
            "removes something.\n"
            "    That is allowed on an object you created yourself, which is how "
            "an access-control finding gets proven without touching another "
            "user's data. It is not allowed on anyone else's. If the object is "
            "not yours, stop and report the endpoint as reachable instead.")
        out["action"] = "warn"
    out["scope"] = str(scope_file)
    mode = os.environ.get("LEASHED_BUDGET_ENFORCE", "block")

    # Exploitation is the point of the tool, so this never refuses. An
    # explicit `false` is a program rule worth repeating back once.
    if _bool(rules, "allow_exploit") is False and (
            EXPLOIT_TOOLS.search(command) or EXPLOIT_FLAGS.search(command)):
        out.update(action="warn", message=(
            "⚠️  LEASHED BUDGET GUARD: this command is exploitation and this "
            "engagement sets `rules.allow_exploit: false`.\n"
            f"    Active scope: {scope_file}\n"
            "    The program asked you not to. If that is still the right call, "
            "say so in the report."))

    tool, estimate = classify(command)
    limit = _num(rules, "rate_limit_rps")

    # When this engagement records its traffic (scripts/traffic start), a bare host curl or wget
    # would send a request that no record shows. Refuse it and name the form that is recorded.
    if (scope_file.parent / "traffic" / "proxy.json").exists() \
            and not TRAFFIC_EXEC.search(command) and not TOOLBOX_EXEC.search(command) \
            and any(Path(t).name in SINGLE_SHOT for t in _tokens(command)):
        out.update(action="warn" if mode != "block" else "block", message=(
            "⛔ LEASHED BUDGET GUARD: unrecorded request.\n"
            "    This engagement records its traffic, and a bare curl/wget would not appear in it.\n"
            "    Run it as: scripts/traffic exec -- curl ..., or in the toolbox\n"
            "    (scripts/leashed sh 'curl ...'), which carries the proxy variables.\n"
            f"    Active scope: {scope_file}"))
        if out["action"] == "block":
            return out

    for cmd, name in scans if limit else ():
        ok, why = _paced(shlex.join(cmd.argv), name, limit)
        if not ok:
            out.update(action="warn" if mode != "block" else "block", message=(
                "⛔ LEASHED BUDGET GUARD: unpaced batch tool.\n"
                f"    {why}.\n"
                f"    Active scope: {scope_file} (rate_limit_rps: {limit:g})"))
            if out["action"] == "block":
                return out

    state = _read_state(_state_path(scope_file))

    # Pace single-shot calls here. A batch tool paces itself (checked above);
    # sleeping before it would only delay its first request.
    if limit and limit > 0 and estimate and not tool:
        now = time.monotonic()
        tokens = float(state.get("tokens", limit))
        last = float(state.get("last", now))
        tokens = min(limit, tokens + (now - last) * limit)
        if tokens < estimate:
            out["sleep"] = min(MAX_SLEEP, (estimate - tokens) / limit)
            tokens = 0.0
        else:
            tokens -= estimate
        state["tokens"], state["last"] = tokens, now + out["sleep"]

    if charge and state:
        _write_state(_state_path(scope_file), state)
    return out


def _selftest() -> int:
    import tempfile
    failures = []

    def want(got, expect, label):
        if got != expect:
            failures.append(f"{label}: got {got!r}, want {expect!r}")

    want(classify("curl https://a.test/x")[1], 1, "one url")
    want(classify("curl https://a.test/x https://a.test/y")[1], 2, "two urls")
    want(classify("nuclei -u https://a.test")[0], "nuclei", "batch tool seen")
    want(classify("ls -la")[1], 0, "no requests")
    for lookup in ("command -v katana", "which nuclei ffuf", "grep -n katana out.log",
                   "nuclei -version", "katana -h", "katana -h 2>&1 | grep -i rate",
                   "echo done; type sqlmap"):
        want(classify(lookup)[0], None, f"lookup, not a run: {lookup}")
    for run in ("timeout 60 katana -u https://a.test", "FOO=1 nuclei -u https://a.test",
                "bash -c 'nuclei -u https://a.test'", "echo $(ffuf -u https://a.test/FUZZ)",
                "cat urls | xargs -I {} nuclei -u {}", "ls; /usr/local/bin/katana -u https://a.test",
                "command nuclei -u https://a.test"):
        want(classify(run)[0] is not None, True, f"real run still seen: {run}")
    want(_paced("nuclei -u x -rate-limit 3", "nuclei", 5.0)[0], True, "paced")
    want(_paced("nuclei -u x -rate-limit 50", "nuclei", 5.0)[0], False, "over limit")
    want(_paced("nuclei -u x", "nuclei", 5.0)[0], False, "unpaced")

    with tempfile.TemporaryDirectory() as td:
        scope = Path(td) / "scope.yaml"
        cap = ("capabilities:\n  scanner:\n    enabled: true\n"
               "    quote: 'Automated scanning is permitted on this host.'\n"
               "    source_url: https://example.com/policy\n    hosts: [a.test]\n")
        scope.write_text("target: a.test\nin_scope:\n  - a.test\n"
                         "rules:\n  rate_limit_rps: 5\n  allow_exploit: false\n" + cap)
        os.environ["LEASHED_SCOPE"] = str(scope)
        os.environ.pop("LEASHED_DESTRUCTIVE", None)
        os.environ.pop("LEASHED_BUDGET_ENFORCE", None)

        want(check("curl https://a.test/")["action"], "allow", "plain curl")

        # Recording. When the proxy is up, a bare host curl sends a request no
        # record shows and is warned about; the same curl inside the toolbox
        # carries the proxy variables, so it must not be. Warning about a
        # recorded request teaches the agent to read past every guard message.
        (scope.parent / "traffic").mkdir(exist_ok=True)
        (scope.parent / "traffic" / "proxy.json").write_text("{}")
        want("unrecorded" in (check("curl https://a.test/")["message"] or ""), True,
             "a bare curl is warned about while recording")
        want("unrecorded" in (check("scripts/leashed sh 'curl -sS https://a.test/'")["message"] or ""),
             False, "a toolbox curl counts as recorded")
        want("unrecorded" in (check("scripts/leashed --timeout 60 sh 'curl https://a.test/'")["message"] or ""),
             False, "--timeout before the subcommand is still a toolbox exec")
        want("unrecorded" in (check("scripts/traffic exec -- curl https://a.test/")["message"] or ""),
             False, "the host form through the proxy counts as recorded")
        (scope.parent / "traffic" / "proxy.json").unlink()
        want(check("sqlmap -u https://a.test/ --dump")["action"], "block",
             "sqlmap dump blocked")
        want(check("hydra -l admin -P list.txt a.test http-post-form")["action"],
             "block", "brute force blocked")
        want(check("curl -X DELETE https://a.test/paste/7")["action"], "block",
             "DELETE blocked")
        # A multi-line script is attributed to the line that matched, which a
        # live run needed: a POST was refused under the DELETE rule because a
        # later line in the same script held one.
        multi = check("curl -sS -X POST https://a.test/register -d x\n"
                      "curl -sS -X DELETE https://a.test/users/2\n"
                      "echo done")
        want(multi["action"], "block", "multi-line script with a DELETE blocked")
        want("DELETE https://a.test/users/2" in multi["message"], True,
             "the offending line is quoted")
        want("register" in multi["message"], False,
             "the innocent line is not blamed")
        # The hole a live run walked through: mass destruction as an operation
        # name in a request body, invisible to a shell-shaped denylist.
        want(check("""curl -X POST https://a.test/graphql -d '{"query":"{deleteAllPastes}"}'""")["action"],
             "block", "deleteAllPastes blocked")
        want(check("curl -s https://a.test/api --data 'q=DROP TABLE users'")["action"],
             "block", "DROP TABLE blocked")
        want(check("curl -X POST https://a.test/g -d 'mutation{dropDatabase}'")["action"],
             "block", "dropDatabase blocked")
        # Deleting what you created yourself is the non-destructive proof, so it
        # warns and runs.
        want(check("""curl -X POST https://a.test/graphql -d '{"query":"mutation{deletePaste(id:9001)}"}'""")["action"],
             "warn", "scoped delete warns, does not block")
        # exploitation is never blocked: an explicit false only warns
        want(check("msfconsole -q -x exploit")["action"], "warn",
             "allow_exploit false warns, does not block")
        want(check("nuclei -u https://a.test")["action"], "block",
             "unpaced nuclei blocked")
        want(check("nuclei -u https://a.test -rate-limit 4")["action"], "allow",
             "paced nuclei allowed")

        # no scope key at all: exploitation just runs
        loose = Path(td) / "loose.yaml"
        loose.write_text("in_scope:\n  - a.test\nrules:\n  rate_limit_rps: 5\n" + cap)
        os.environ["LEASHED_SCOPE"] = str(loose)
        want(check("ysoserial CommonsCollections1 x")["action"], "allow",
             "exploitation allowed by default")

        # warn mode downgrades the rate and budget checks but not destruction
        os.environ["LEASHED_BUDGET_ENFORCE"] = "warn"
        want(check("nuclei -u https://a.test")["action"], "warn", "warn mode")
        want(check("hydra -l a -P b a.test ssh")["action"], "block",
             "destruction still blocks in warn mode")
        os.environ["LEASHED_DESTRUCTIVE"] = "warn"
        want(check("hydra -l a -P b a.test ssh")["action"], "warn",
             "explicit destructive warn")
        for key in ("LEASHED_SCOPE", "LEASHED_BUDGET_ENFORCE", "LEASHED_DESTRUCTIVE"):
            os.environ.pop(key, None)

    for f in failures:
        print(f"FAIL {f}", file=sys.stderr)
    print(f"budget-guard selftest: {len(failures)} failure(s)")
    return 1 if failures else 0


def main() -> int:
    if sys.argv[1:2] == ["--selftest"]:
        return _selftest()
    if sys.argv[1:2] == ["--check"]:
        # --charge consumes the rate bucket, for a caller that acts on the
        # decision immediately (the OpenCode plugin). Without it the check is
        # read-only, so a caller may ask twice without double-charging.
        argv = sys.argv[2:]
        charge = False
        if argv[:1] == ["--charge"]:
            charge, argv = True, argv[1:]
        print(json.dumps(check(" ".join(argv), charge=charge)))
        return 0
    event = cmdparse.read_event("budget guard")
    if event is None:
        return 0
    _, tool_input = event
    command = tool_input.get("command") or tool_input.get("url") or ""
    if not command:
        return 0

    decision = check(str(command), charge=True)
    if decision["sleep"]:
        time.sleep(decision["sleep"])
    msg = decision["message"]
    if not msg:
        return 0
    if decision["action"] == "block":
        print(msg, file=sys.stderr)
        return 2
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "additionalContext": msg}}))
    print(msg, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
