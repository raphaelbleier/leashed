"""Acceptance gate for one finding (stdlib only, no network): what tools/finding-lint needs before "ready".

It checks that the required records exist, are fresh and do not contradict each other. It cannot tell whether
what they say is true; the independent reproduction does that.

findings/<id>/gate.yaml (flat, same format as finding.yaml):
  class                access-control | idor | xss | open-redirect (usual spellings); others warn: no class rule
  impact_demonstrated  what the pinned evidence shows     impact_inferred  what is only assumed (may be empty)
  victim               who is harmed                      evidence_row     manifest row (proof) showing it
  override_reason      required when severity is below Medium
  bydesign_quote + bydesign_url, or sibling_control_row (manifest row where a sibling enforces the rule)
  exclusion_quote      nearest exclusion of the program policy ("none listed" is an answer)
  objection, objection_answer   the answer a triager is likely to give, and why it does not hold
  dup_review           required when dupcheck.txt has hits
  disclosed_checked    URL checked by hand, required when dup pressure is UNKNOWN
"""
import datetime
import math
import os
import re
import urllib.parse

from . import evidence, fyaml

NAME = "gate.yaml"
MAX_AGE_DAYS = 3
REQUIRED = ("class", "impact_demonstrated", "victim", "evidence_row", "exclusion_quote", "objection",
            "objection_answer")
RUN_FILE = "poc-run-fresh.txt"
SEVERITIES = ("none", "info", "informational", "low", "medium", "high", "critical", "p1", "p2", "p3", "p4", "p5")

_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "UI": {"N": .85, "R": .62},
      "C": {"H": .56, "L": .22, "N": 0}, "I": {"H": .56, "L": .22, "N": 0}, "A": {"H": .56, "L": .22, "N": 0},
      "PR": {"N": .85, "L": .62, "H": .27}, "S": {"U": 0, "C": 1}}


def cvss31(vector):
    """CVSS 3.1 base score (FIRST specification, section 7.1), or None for an incomplete or non-3.1 vector."""
    if not str(vector).startswith("CVSS:3.1/"):
        return None
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    if any(m.get(k) not in _W[k] for k in _W):
        return None
    changed = m["S"] == "C"
    w = {k: _W[k][m[k]] for k in _W}
    if changed:
        w["PR"] = {"N": .85, "L": .68, "H": .5}[m["PR"]]
    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    total = impact + 8.22 * w["AV"] * w["AC"] * w["PR"] * w["UI"]
    x = round(min((1.08 if changed else 1) * total, 10) * 100000)
    return x / 100000 if x % 10000 == 0 else (math.floor(x / 10000) + 1) / 10


def rating(score):
    return "none" if score == 0 else "low" if score < 4 else "medium" if score < 7 else \
        "high" if score < 9 else "critical"


def cvss_check(d):
    """(errors, warnings): the severity word of a finding must match its CVSS 3.1 vector."""
    vector, sev = d.get("cvss", ""), d.get("severity", "").lower()
    if vector.startswith("CVSS:3.1/"):
        score = cvss31(vector)
        if score is None:
            return [f"cvss: incomplete or invalid 3.1 vector {vector!r}"], []
        sev = {"info": "none", "informational": "none"}.get(sev, sev)
        if sev in ("none", "low", "medium", "high", "critical") and sev != rating(score):
            return [f"severity {d['severity']} disagrees with the cvss vector: {score} is {rating(score)}"], []
    elif vector.startswith("CVSS:"):
        return [], ["cvss: only 3.1 base scores are computed"]
    return [], []


def real_date(value):
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value or ""):
            return datetime.date.fromisoformat(value)
    except ValueError:
        pass
    return None


def _age_ok(value, limit):
    day = real_date(value)
    # one day of slack: the writer may be a timezone ahead
    return day is not None and -1 <= (datetime.date.today() - day).days <= limit


def dup_header(text):
    """The "key: value" lines before the first "## " section of a dupcheck.txt."""
    head = {}
    for line in text.splitlines():
        if line.startswith("## "):
            break
        m = re.match(r"(date|queries|pressure|hits):\s*(.*)$", line)
        if m:
            head.setdefault(m.group(1), m.group(2).strip())
    return head


def _dupcheck(fdir, g):
    try:
        with open(os.path.join(fdir, "dupcheck.txt"), encoding="utf-8", errors="replace") as f:
            h = dup_header(f.read())
    except OSError:
        return ["dupcheck.txt missing (tools/dupcheck <program> \"keywords\" --out <finding dir>)"]
    errs = []
    if not _age_ok(h.get("date"), MAX_AGE_DAYS):
        errs.append(f"dupcheck.txt: date {h.get('date') or 'missing'} is not within {MAX_AGE_DAYS} days (re-run with --out)")
    if not h.get("queries"):
        errs.append("dupcheck.txt: no keyword queries")
    if not h.get("hits", "").isdigit():
        errs.append("dupcheck.txt: no hits count")
    elif int(h["hits"]) and not g.get("dup_review"):
        errs.append(f"dupcheck.txt lists {h['hits']} hit(s): gate.yaml dup_review must say why this is not one of them")
    if h.get("pressure", "") not in ("COLD", "WARM", "HOT") and not re.search(r"https?://", g.get("disclosed_checked", "")):
        errs.append("dup pressure UNKNOWN: gate.yaml disclosed_checked needs the URL you checked by hand")
    return errs


def _fresh_run(fdir):
    p = os.path.join(fdir, RUN_FILE)
    if not os.path.isfile(p):
        return [f"{RUN_FILE} missing (save a run of the validator on fresh state)"]
    with open(p, encoding="utf-8", errors="replace") as f:
        text = f.read()
    # "[+] " style markers may precede a label
    lead = r"(?m)^[ \t]*(?:\[[^\]\n]*\][ \t]*)?"
    labels = r"(?:BASELINE|BYPASS|CONTROL)\b"
    errs = [f"{RUN_FILE} lacks {w} at the start of a line" for w in ("BASELINE", "BYPASS", "CONTROL")
            if not re.search(rf"{lead}{w}\b", text)]
    verdict = rf"{lead}(?:(?:VERDICT|RESULT)[ \t]*[:=]?[ \t]*)?"
    if re.search(rf"{verdict}FAIL(?:ED)?\b", text) or re.search(rf"{lead}{labels}.*\bFAIL(?:ED)?\b", text):
        errs.append(f"{RUN_FILE} has a FAIL verdict")
    elif not re.search(rf"{verdict}PASS\b", text):
        errs.append(f"{RUN_FILE} has no PASS verdict line")
    poc = os.path.join(fdir, "poc.py")
    if os.path.isfile(poc) and os.path.getmtime(p) < os.path.getmtime(poc):
        errs.append(f"{RUN_FILE} is older than poc.py")
    return errs


def _readable(fdir, rows):
    errs = []
    for r in rows:
        for kind, shape in (("request", r"[A-Z]+ (?:/|https?://|\*)\S*(?: HTTP/[\d.]+)?$"),
                            ("response", r"HTTP/[\d.]+ \d{3}\b")):
            if not re.match(shape, _message(os.path.join(fdir, r.get(kind, "")))[0]):
                errs.append(f"evidence: row {r.get('n')} ({r.get('role')}): {kind} "
                            f"{'request' if kind == 'request' else 'status'} line not readable")
    return errs


# ---------- class rules: refuse only when every pinned proof contradicts the claimed class ----------
def _message(path):
    """(first line, {header: value}, body) of a pinned HTTP message, curl -v prefixes allowed."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return "", {}, ""
    lines = text.replace("\r\n", "\n").split("\n")
    while len(lines) > 1 and re.match(r"\s*$|[*{}]( |$)", lines[0]):  # curl -v connection chatter
        del lines[0]

    def bare(l):  # curl -v prefix; only in the head, a body line may start with "<"
        return re.sub(r"^[<>] ?", "", l).strip()

    first = bare(lines[0])
    head = {}
    i = 0 if first.startswith(":") else 1
    while i < len(lines) and bare(lines[i]):
        m = re.match(r"(:?[^:]+):(.*)", bare(lines[i]))
        if m:
            head.setdefault(m.group(1).strip().lower(), m.group(2).strip())
        i += 1
    if first.startswith(":"):  # HTTP/2 pseudo-headers stand in for the first line
        if ":status" in head:
            first = "HTTP/2 " + head[":status"]
        elif ":method" in head and ":path" in head:
            first = f"{head[':method']} {head[':path']}"
            head.setdefault("host", head.get(":authority", ""))
    return first, head, "\n".join(lines[i + 1:])


def _route(fdir, row):
    """(path with object ids collapsed, Host) of a row's request, or None."""
    line, head, _ = _message(os.path.join(fdir, row.get("request", "")))
    m = re.match(r"[A-Z]+ (\S+)", line)
    if not m:
        return None
    u = urllib.parse.urlsplit(m.group(1))
    path = re.sub(r"(?<=/)(?:\d+|[0-9a-fA-F-]{16,}|(?=[^/]*\d)[A-Za-z0-9_-]{16,})(?=/|$)", "{id}", u.path)
    return path, (u.netloc or head.get("host", "")).lower()


def _access(fdir, rows, proofs):
    doubts, contradicted = [], 0
    for p in proofs:
        route = _route(fdir, p)
        if route is None:
            doubts.append(f"row {p.get('n')}: request line not readable, identities not compared")
            continue
        ids = [evidence.identity_of(fdir, r) for r in rows if _route(fdir, r) == route]
        if "anon" in ids and set(ids) != {"anon"} or len(set(ids) - {"?", "anon"}) > 1:
            continue
        if len(ids) > 1 and "?" in ids:
            doubts.append(f"row {p.get('n')}: cannot tell the identities on {route[0]} apart (pin with --identity)")
        else:
            contradicted += 1
    if proofs and contradicted == len(proofs):
        return ["access control needs two identities on one route: no proof route has a second identity pinned"], doubts
    return [], doubts


_RUNS = re.compile(r"(text/html|application/xhtml\+xml|image/svg\+xml|(text|application)/(xml|javascript))$", re.I)


def _xss(fdir, proofs):
    types = []
    for p in proofs:
        line, head, _ = _message(os.path.join(fdir, p.get("response", "")))
        ctype = head.get("content-type", "").split(";")[0].strip()
        if not line.startswith("HTTP/") or not ctype:
            return [], [f"row {p.get('n')}: no Content-Type to judge, media type not checked"]
        types.append(ctype)
    if types and not any(_RUNS.match(t) for t in types):
        return [f"xss needs a browser-executed media type; every proof is {', '.join(sorted(set(types)))} "
                "(pin the response the browser executes)"], []
    return [], []


def _redirect(fdir, proofs):
    for p in proofs:
        line, head, body = _message(os.path.join(fdir, p.get("response", "")))
        route = _route(fdir, p)
        if not line.startswith("HTTP/") or not route or not route[1]:
            return [], [f"row {p.get('n')}: redirect target not checked (unreadable request or response)"]
        loc = head.get("location")
        if loc is None:
            if re.search(r"(?i)http-equiv=.?refresh|<script|location\s*[.=]|window\.open", body) or "refresh" in head:
                return [], [f"row {p.get('n')}: client-side redirect, target not checked"]
            continue
        try:
            host = urllib.parse.urlsplit(loc.replace("\\", "/")).netloc
        except ValueError:
            return [], [f"row {p.get('n')}: unreadable Location"]
        if host and host.lower() != route[1]:
            return [], []
    return (["open redirect needs an off-site Location or a client redirect; no proof has one"], []) if proofs else ([], [])


def class_rules(fdir, name, rows):
    proofs = [r for r in rows if r.get("role") == "proof"]
    words = re.findall(r"[a-z0-9]+", name.lower())
    flat = "".join(words)
    if "xss" in words or "crosssitescripting" in flat:
        return _xss(fdir, proofs)
    if {"idor", "bola", "bfla", "authz", "authorization"} & set(words) or "accesscontrol" in flat:
        return _access(fdir, rows, proofs)
    if "openredirect" in flat or "unvalidatedredirect" in flat:
        return _redirect(fdir, proofs)
    return [], [f"class {name!r}: no class rule, the evidence is not checked against it"] if name else []


# ---------- the gate ----------
def check(fdir, d):
    """(errors, warnings) for the finding.yaml dict d; errors non-empty = not ready to submit."""
    errs, warns = [], []
    if d.get("l_level") != "L4":
        errs.append("ready needs l_level L4 (validator + independent reproduction)")
    if d.get("verification") != "verified":
        errs.append("ready needs verification: verified")
    if not _age_ok(d.get("dupcheck_date"), MAX_AGE_DAYS):
        errs.append(f"ready needs dupcheck_date within {MAX_AGE_DAYS} days (got {d.get('dupcheck_date') or 'none'})")
    if not _age_ok(d.get("repro_date"), 100000):
        errs.append("ready needs repro_date (a real date, not in the future)")

    ve, vw, _ = evidence.verify(fdir)
    errs += ["evidence: " + e for e in ve]
    warns += ["evidence: " + w for w in vw]
    try:
        manifest = evidence.load(fdir) or {}
    except (OSError, ValueError):
        manifest = {}
    rows = manifest.get("rows") or []
    pairs = {}
    for role in ("baseline", "proof", "control"):
        have = [(r.get("request_sha256"), r.get("response_sha256")) for r in rows if r.get("role") == role]
        if not have:
            errs.append(f"evidence: no row with role {role}")
        for pair in have:
            if pairs.setdefault(pair, role) != role:
                errs.append(f"evidence: {role} and {pairs[pair]} pin the same request and response")

    errs += _readable(fdir, rows)

    try:
        with open(os.path.join(fdir, NAME), encoding="utf-8", errors="replace") as f:
            g, perr = fyaml.loads(f.read())
    except OSError:
        g, perr = None, []
    if g is None:
        errs.append(f"{NAME} missing (keys: {', '.join(REQUIRED)}, bydesign_quote, bydesign_url)")
        g = {}
    else:
        errs += [f"{NAME}: {e}" for e in perr]
        errs += [f"{NAME}: {k} is empty" for k in REQUIRED if not g.get(k)]
        role = {str(r.get("n")): r.get("role") for r in rows}
        if g.get("evidence_row") and role.get(g["evidence_row"]) not in ("proof", "verification"):
            errs.append(f"{NAME}: evidence_row {g['evidence_row']} is not a proof row of the manifest")
        if g.get("sibling_control_row"):
            if g["sibling_control_row"] not in role:
                errs.append(f"{NAME}: sibling_control_row {g['sibling_control_row']} is not in the manifest")
        elif not (g.get("bydesign_quote") and g.get("bydesign_url")):
            errs.append(f"{NAME}: needs bydesign_quote and bydesign_url, or sibling_control_row")

    ce, cw = cvss_check(d)
    errs += ce
    warns += cw
    score = cvss31(d.get("cvss", ""))
    low = d.get("severity", "").lower() in ("none", "info", "informational", "low", "p4", "p5")
    if score is None:
        errs.append("ready needs a complete CVSS 3.1 vector in cvss")
    if not d.get("severity"):
        errs.append("ready needs a severity")
    elif d["severity"].lower() not in SEVERITIES:
        errs.append(f"unknown severity {d['severity']!r} (allowed: {'|'.join(SEVERITIES)})")
    elif (low or score is not None and score < 4) and not g.get("override_reason"):
        errs.append(f"severity below Medium: {NAME} override_reason says why it is still worth filing")

    errs += _dupcheck(fdir, g)
    errs += _fresh_run(fdir)
    ce, cw = class_rules(fdir, g.get("class", ""), rows)
    return errs + ce, warns + cw
