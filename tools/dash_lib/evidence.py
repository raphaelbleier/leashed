"""Evidence manifest helpers: redaction, pinning, verification (stdlib only, no network).

Layout inside a finding dir:
  evidence/raw/<NN>-<role>-request.<ext>, evidence/raw/<NN>-<role>-response.<ext>   (redacted copies)
  evidence/manifest.json  {"finding", "evidence_version", "rows": [{n, role, request, request_sha256, response,
                           response_sha256, note, caido_id, pinned_at, source_request, source_response, redactions}]}
Paths in the manifest are relative to the finding dir.
"""
import datetime
import hashlib
import json
import os
import re

ROLES = ("baseline", "proof", "control", "verification")
MANIFEST = os.path.join("evidence", "manifest.json")
RAW = os.path.join("evidence", "raw")
REPORT_FILES = ("report.md", "report-draft.md", "report-ywh.md", "intigriti-report.md", "intigriti-report-text.md",
                "H1-FORM.md", "h1-upload-body.md", "user-report.md", "body.md")
R = "[REDACTED]"

# header names whose whole value is a credential
_HDR = re.compile(r"^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|"
                  r"x-csrf-token|x-xsrf-token|x-amz-security-token|x-goog-api-key|private-token)(\s*:\s*)(.*)$", re.I | re.M)
# key names (JSON / form / query / header) that look like a secret
_KEY = (r"[A-Za-z0-9_.-]*(?:token|session|sess_?id|passw(?:or)?d|passwd|pwd|secret|api_?key|apikey|access_?key|"
        r"private_?key|client_?secret|auth_?code|jwt|csrf|xsrf|signature|cookie|otp|mfa_?code|refresh)[A-Za-z0-9_.-]*")
_JSON = re.compile(r'("' + _KEY + r'"\s*:\s*)("(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*)', re.I)
_FORM = re.compile(r"(?<![A-Za-z0-9_])(" + _KEY + r"=)([^&\s\"'<>;#]+)", re.I)
_HDRKEY = re.compile(r"^(x-" + _KEY + r")(\s*:\s*)(.+)$", re.I | re.M)
_BEARER = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}", re.I)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")


def redact(text):
    """Return (redacted_text, count)."""
    n = 0

    def sub(rx, repl, t):
        nonlocal n
        t, k = rx.subn(repl, t)
        n += k
        return t

    t = sub(_HDR, lambda m: m.group(1) + m.group(2) + R, text)
    t = sub(_HDRKEY, lambda m: m.group(1) + m.group(2) + R, t)
    t = sub(_JSON, lambda m: m.group(0) if m.group(2) in ('""', '"' + R + '"') else m.group(1) + '"' + R + '"', t)
    t = sub(_FORM, lambda m: m.group(1) + R if m.group(2) != R else m.group(0), t)
    t = sub(_BEARER, lambda m: m.group(1) + " " + R, t)
    t = sub(_JWT, R, t)
    return t, n


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def load(fdir):
    p = os.path.join(fdir, MANIFEST)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def save(fdir, m):
    p = os.path.join(fdir, MANIFEST)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(m, f, indent=1)
        f.write("\n")
    os.replace(tmp, p)


def _copy_redacted(src, dst):
    raw = open(src, "rb").read()
    text = raw.decode("utf-8", errors="surrogateescape")
    red, n = redact(text)
    with open(dst, "wb") as f:
        f.write(red.encode("utf-8", errors="surrogateescape"))
    return n


def pin(fdir, role, req, resp, note="", caido_id=None):
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    for s in (req, resp):
        if not os.path.isfile(s):
            raise FileNotFoundError(s)
    m = load(fdir) or {"finding": os.path.basename(os.path.abspath(fdir)), "evidence_version": 0, "rows": []}
    num = max([r.get("n", 0) for r in m["rows"]] + [0]) + 1
    os.makedirs(os.path.join(fdir, RAW), exist_ok=True)
    row = {"n": num, "role": role}
    total = 0
    for kind, src in (("request", req), ("response", resp)):
        ext = os.path.splitext(src)[1] or ".txt"
        rel = os.path.join(RAW, f"{num:02d}-{role}-{kind}{ext}")
        total += _copy_redacted(src, os.path.join(fdir, rel))
        row[kind] = rel
        row[kind + "_sha256"] = sha256(os.path.join(fdir, rel))
        row["source_" + kind] = os.path.basename(src)
    row.update(note=note or "", caido_id=caido_id, redactions=total,
               pinned_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    m["rows"].append(row)
    m["evidence_version"] = int(m.get("evidence_version", 0)) + 1
    save(fdir, m)
    return m, row


def report_file(fdir):
    """Newest report text file in the finding dir (or None)."""
    c = [os.path.join(fdir, n) for n in REPORT_FILES if os.path.isfile(os.path.join(fdir, n))]
    return max(c, key=os.path.getmtime) if c else None


def verify(fdir):
    """-> (errors, warnings, info). errors non-empty = verification failed."""
    errs, warns, info = [], [], []
    try:
        m = load(fdir)
    except (OSError, ValueError) as e:
        return [f"manifest unreadable: {e}"], warns, info
    if m is None:
        return [f"no {MANIFEST} (pin evidence with tools/evidence-pin)"], warns, info
    rows = m.get("rows") or []
    if not rows:
        errs.append("manifest has no rows")
    for r in rows:
        for kind in ("request", "response"):
            rel = r.get(kind)
            if not rel:
                errs.append(f"row {r.get('n')}: no {kind} file listed")
                continue
            p = os.path.join(fdir, rel)
            if not os.path.isfile(p):
                errs.append(f"row {r.get('n')} ({r.get('role')}): missing file {rel}")
            elif sha256(p) != r.get(kind + "_sha256"):
                errs.append(f"row {r.get('n')} ({r.get('role')}): sha256 mismatch for {rel}")
        if r.get("role") not in ROLES:
            errs.append(f"row {r.get('n')}: unknown role {r.get('role')!r}")
    if not any(r.get("role") == "control" for r in rows):
        errs.append("no row with role control (negative control missing)")
    if m.get("evidence_version") != len(rows):
        warns.append(f"evidence_version {m.get('evidence_version')} != {len(rows)} rows")
    rep = report_file(fdir)
    if rep:
        rt = os.path.getmtime(rep)
        newer = []
        for dp, _dn, fn in os.walk(os.path.join(fdir, "evidence")):
            for f in fn:
                p = os.path.join(dp, f)
                if os.path.getmtime(p) > rt:
                    newer.append(os.path.relpath(p, fdir))
        if newer:
            warns.append(f"REPORT STALE: {len(newer)} evidence file(s) newer than {os.path.basename(rep)}: "
                         + ", ".join(sorted(newer)[:5]) + (" ..." if len(newer) > 5 else ""))
    else:
        info.append("no report text file found (" + ", ".join(REPORT_FILES[:3]) + ", ...)")
    info.append(f"{len(rows)} row(s), evidence_version {m.get('evidence_version')}, roles: "
                + ", ".join(sorted({str(r.get('role')) for r in rows})))
    return errs, warns, info
