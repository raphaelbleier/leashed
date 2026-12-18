"""finding.yaml schema + a flat YAML reader/writer (stdlib only, no PyYAML).

Format: one `key: value` per line, scalar strings only, `#` comments. Values are written double-quoted when
they need it (empty, special first char, ': ', ' #', quotes, newlines). Shared by tools/finding-lint,
tools/evidence-pin, tools/evidence-verify, tools/lessons, tools/submit-watch and the dashboard (read-only there).
"""
import os
import re

FIELDS = ["id", "program", "platform", "title", "severity", "cvss", "status", "report_state", "report_ref",
          "l_level", "verification", "counterevidence", "dupcheck_date", "repro_date", "blocker", "note"]
ENUMS = {
    "status": ["draft", "validated", "repro_ok", "ready", "submitted", "triaged", "resolved", "duplicate",
               "informative", "na", "killed"],
    "report_state": ["none", "submitted", "accepted", "rejected", "duplicate"],
    "l_level": ["L0", "L1", "L2", "L3", "L4"],
    "verification": ["verified", "unverified", "blocked", "not_assessed", "false_positive"],
    "blocker": ["none", "h1-trial", "bc-queue", "it-limit", "program"],
}
DATES = ("dupcheck_date", "repro_date")
# report outcome on the platform is final: the finding leaves the submit queue
CLOSED = {"resolved", "duplicate", "informative", "na", "killed"}
ON_PLATFORM = {"submitted", "triaged", "resolved", "duplicate", "informative", "na"}
NAME = "finding.yaml"


def _unquote(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        out, i, s = [], 0, v[1:-1]
        while i < len(s):
            c = s[i]
            if c == "\\" and i + 1 < len(s):
                n = s[i + 1]
                out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(n, "\\" + n))
                i += 2
                continue
            out.append(c)
            i += 1
        return "".join(out)
    if len(v) >= 2 and v[0] == "'" and v[-1] == "'":
        return v[1:-1].replace("''", "'")
    return re.sub(r"\s+#.*$", "", v).strip()


def _quote_close(v):
    """Index of the closing quote of a quoted scalar starting at v[0], or -1."""
    q = v[0]
    i = 1
    while i < len(v):
        if q == '"' and v[i] == "\\":
            i += 2
            continue
        if v[i] == q:
            if q == "'" and i + 1 < len(v) and v[i + 1] == "'":
                i += 2
                continue
            return i
        i += 1
    return -1


def loads(text):
    """Parse flat YAML -> (dict, errors). Duplicate keys and malformed lines are reported, not fatal."""
    d, errs = {}, []
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or s == "---":
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:(?:\s+(.*))?$", line.rstrip())
        if not m or line[0].isspace():
            errs.append(f"line {n}: not a flat 'key: value' line")
            continue
        k, v = m.group(1), (m.group(2) or "").strip()
        if v[:1] in ('"', "'"):
            e = _quote_close(v)
            if e < 0:
                errs.append(f"line {n}: unterminated quote")
                continue
            rest = v[e + 1:].strip()
            if rest and not rest.startswith("#"):
                errs.append(f"line {n}: text after closing quote")
            v = v[:e + 1]
        elif v[:1] in ("[", "{", "|", ">", "&", "*", "!"):
            errs.append(f"line {n}: only plain scalars are supported ({k})")
        if k in d:
            errs.append(f"line {n}: duplicate key {k}")
        d[k] = _unquote(v)
    return d, errs


def _needs_quote(v):
    return (v == "" or v != v.strip() or v[0] in "\"'#[]{}|>&*!%@`,?-:" or ": " in v or " #" in v
            or "\n" in v or "\t" in v or v.endswith(":") or v.lower() in ("null", "~", "true", "false", "yes", "no"))


def q(v):
    v = "" if v is None else str(v)
    if not _needs_quote(v):
        return v
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t") + '"'


def dumps(d, header=None):
    lines = [f"# {h}" for h in (header or [])]
    keys = FIELDS + sorted(k for k in d if k not in FIELDS)
    lines += [f"{k}: {q(d.get(k, ''))}" for k in keys if k in d or k in FIELDS]
    return "\n".join(lines) + "\n"


def path_of(fdir):
    return os.path.join(fdir, NAME)


def read(fdir):
    """dict of the finding.yaml in fdir, or None when absent/unreadable."""
    try:
        with open(path_of(fdir), encoding="utf-8", errors="replace") as f:
            return loads(f.read())[0]
    except OSError:
        return None


def write(fdir, d, header=None):
    p = path_of(fdir)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(dumps(d, header))
    os.replace(tmp, p)


def finding_dirs(root):
    """All finding dirs: engagements/*/findings/<id>/ and engagements/*/findings/evidence/<id>/.
    Skips evidence/ itself, caches and evidence-only folders (unredacted-*)."""
    out = []
    eng = os.path.join(root, "engagements")
    try:
        slugs = sorted(os.listdir(eng))
    except OSError:
        return out
    for s in slugs:
        fd = os.path.join(eng, s, "findings")
        if not os.path.isdir(fd):
            continue
        for base in (fd, os.path.join(fd, "evidence")):
            try:
                names = sorted(os.listdir(base))
            except OSError:
                continue
            for n in names:
                p = os.path.join(base, n)
                if (not os.path.isdir(p) or n.startswith((".", "unredacted")) or n in ("__pycache__", "evidence")
                        or (base == fd and n in ("upload", "h1-upload"))):
                    continue
                out.append(p)
    return out
