"""Evidence manifest helpers: redaction, pinning, verification (stdlib only, no network).

Layout inside a finding dir:
  evidence/raw/<NN>-<role>-request.<ext>, evidence/raw/<NN>-<role>-response.<ext>   (redacted copies)
  evidence/manifest.json  {"finding", "evidence_version", "rows": [{n, role, request, request_sha256, response,
                           response_sha256, identity, note, caido_id, pinned_at, source_request, source_response,
                           redactions}], "marker": optional}
Paths in the manifest are relative to the finding dir.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import urllib.parse

ROLES = ("baseline", "proof", "control", "verification")
MANIFEST = os.path.join("evidence", "manifest.json")
RAW = os.path.join("evidence", "raw")
REPORT_FILES = ("report.md", "report-draft.md", "report-ywh.md", "intigriti-report.md", "intigriti-report-text.md",
                "H1-FORM.md", "h1-upload-body.md", "user-report.md", "body.md")
R = "[REDACTED]"

# header names whose whole value is a credential
_HDR_NAMES = (r"(?:(?:proxy-)?authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|"
              r"x-csrf-token|x-xsrf-token|x-amz-security-token|x-goog-api-key|private-token)")
# line start, optionally indented or prefixed like curl -v output
_PRE = r"^([ \t]*(?:[<>*][ \t]*)?"
_HDR = re.compile(_PRE + _HDR_NAMES + r")([ \t]*:[ \t]*)([^\r\n]*)", re.I | re.M)
# key names (JSON / form / query / header) that look like a secret
# bounded: unbounded runs on both sides make a long minified line quadratic
_KEY = (r"[A-Za-z0-9_.-]{0,80}(?:token|session|sess_?id|passw(?:or)?d|passwd|pwd|secret|api_?key|apikey|access_?key|"
        r"private_?key|client_?secret|auth_?code|jwt|csrf|xsrf|signature|cookie|otp|mfa_?code|refresh)[A-Za-z0-9_.-]{0,80}")
# secrets only under exactly this name: "author" or "monkey" are not credentials
_EXACT = r"(?:auth|key|sid|sig|pin|passcode|credentials?|assertion|samlresponse|samlrequest)"
_NAME = r"(?:" + _KEY + r"|" + _EXACT + r")"
_VALUE = r'("(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*|\[[^\[\]{}]*\])'
_JSON = re.compile(r'("' + _NAME + r'"\s*:\s*)' + _VALUE, re.I)
_ESCJSON = re.compile(r'(\\+"' + _NAME + r'\\+"\s*:\s*\\+")((?:(?!\\+")[^\r\n])+)', re.I)
_FORM = re.compile(r"(?<![A-Za-z0-9_])(" + _KEY + r"=)([^&\s\"'<>;#]+)", re.I)
# query / form parameters too generic to match anywhere else
_PARAM = re.compile(r"((?:[?&#]|^)(?:code|ticket|state|" + _EXACT + r")=)([^&\s\"'<>;#]+)", re.I | re.M)
_SECRET_HDR = (r"(?!www-authenticate|refresh)[A-Za-z0-9-]{0,80}(?:token|session|secret|api-?key|passw|signature|"
               r"auth(?!ors?(?![a-z])))[A-Za-z0-9-]{0,80}")
_HDRKEY = re.compile(_PRE + _SECRET_HDR + r")([ \t]*:[ \t]*)([^\r\n]+)", re.I | re.M)
# a quoted header on a command line: -H 'Cookie: ...'
_QHDR = re.compile(r"""((["'])(?:""" + _HDR_NAMES + "|" + _SECRET_HDR + r""")[ \t]*:[ \t]*)((?:(?!\2)[^\r\n])+)""", re.I)
# curl -b name=value (without "=" it is a cookie jar file) and -u user:password, also bundled as -sb / -su
_CURL_B = re.compile(r"""(?<!\S)((?:-[A-Za-z]{0,8}b|--cookie)(?:[ \t]+|=)?)("[^"\r\n]*=[^"\r\n]*"|'[^'\r\n]*=[^'\r\n]*'|"""
                     r"""[^\s'"=]+=[^\s'"]*)""")
_CURL_U = re.compile(r"""(?<!\S)((?:-[A-Za-z]{0,8}[uU]|--(?:proxy-)?user)(?:[ \t]+|=)?)("[^"\r\n:]*:[^"\r\n]*"|"""
                     r"""'[^'\r\n:]*:[^'\r\n]*'|[^\s'":]+:[^\s'"]+)""")
# only user:password@ ; a bare user@ is what redirect and SSRF proofs are made of
_USERINFO = re.compile(r"""(\b[a-z][a-z0-9+.-]{0,20}://)([^\s/?#"'<>@:]{0,100}:[^\s/?#"'<>@]{1,200})(?=@)""", re.I)
_WSPROTO = re.compile(_PRE + r"Sec-WebSocket-Protocol[ \t]*:[ \t]*(?:bearer|(?:access_)?token|authorization)[ \t]*,[ \t]*)"
                      r"([^\r\n]+)", re.I | re.M)
_TAG = re.compile(r"<(?:input|meta)\b[^<>]{0,2000}>", re.I)
_TAGNAME = re.compile(r"""\b(?:name|id|property)\s*=\s*["']?([^"'\s>]{1,200})""", re.I)
_TAGVALUE = re.compile(r"""(\b(?:value|content)\s*=\s*)("[^"]*"|'[^']*'|[^\s>"']+)""", re.I)
_QUOTED = re.compile(r"('" + _NAME + r"'\s*:\s*)('(?:[^'\\\r\n]|\\.)*'|-?\d[\d.]*)", re.I)
_URLJSON = re.compile(r"(%22" + _NAME + r"%22(?:%20|\+)*%3A(?:%20|\+)*(?:%22)?)((?:(?!%22|%2C|%7D)[^\s&\"'<>;])+)", re.I)
_XML = re.compile(r"(<((?:[A-Za-z0-9_-]{1,40}:)?" + _NAME + r")(?:\s[^<>]{0,500})?>)([^<]+)(?=</\2>)", re.I)
_MULTIPART = re.compile(r'(\bname="(?:code|' + _NAME + r')"[^\r\n]*\r?\n(?:[A-Za-z-]+:[^\r\n]*\r?\n)*\r?\n)([^\r\n]+)', re.I)
_PATH = re.compile(r"(/(?:reset(?:[-_]password)?|password[-_]reset|verify(?:[-_]email)?|confirm(?:ation)?|invite|"
                   r"invitation|activate|magic(?:[-_]link)?|recover)/)(?=[A-Za-z._~-]*\d)([A-Za-z0-9._~-]{8,})", re.I)
_AWS = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_BEARER = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}", re.I)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_SECRET_NAME = re.compile(_NAME + "|" + _HDR_NAMES, re.I)


def _walk(v, secret=False, cookies=False):
    """Redact a parsed JSON value by structure (HAR name/value pairs, JSON inside strings)."""
    n = 0
    if isinstance(v, dict):
        pair = "value" in v and (cookies or bool(_SECRET_NAME.fullmatch(str(v.get("name", "")))))
        out = {}
        for k, x in v.items():
            if k == "value" and (pair or secret) and x not in ("", None, R):
                out[k], c = R, 1
            else:
                out[k], c = _walk(x, bool(_SECRET_NAME.fullmatch(k)), k.lower() == "cookies")
            n += c
        return out, n
    if isinstance(v, list):
        out = []
        for x in v:
            y, c = _walk(x, secret, cookies)
            out.append(y)
            n += c
        return out, n
    if secret and not isinstance(v, bool) and v not in ("", None, R):
        return R, 1
    if isinstance(v, str):
        return redact(v)
    return v, 0


def _structured(text):
    """Redact a JSON document, or the JSON body of an HTTP message; unchanged when there is nothing to redact."""
    m = re.search(r"\r?\n\r?\n", text)
    for start in (0, m.end() if m else None):
        if start is None or text[start:].lstrip()[:1] not in ("{", "["):
            continue
        try:
            obj, n = _walk(json.loads(text[start:]))
        except (ValueError, RecursionError):
            continue
        if n:
            return text[:start] + json.dumps(obj, ensure_ascii=False), n
    return text, 0


def redact(text):
    """Return (redacted_text, count)."""
    text, n = _structured(text)

    def sub(rx, repl, t):
        nonlocal n
        t, k = rx.subn(repl, t)
        n += k
        return t

    def keep_done(m):
        return m.group(0) if m.group(2).strip('"') in ("", R) else m.group(1) + R

    def tag(m):
        nonlocal n
        name = _TAGNAME.search(m.group(0))
        if not name or not _SECRET_NAME.fullmatch(name.group(1)):
            return m.group(0)

        def value(v):
            nonlocal n
            if v.group(2).strip("\"'") in ("", R):
                return v.group(0)
            n += 1
            q = v.group(2)[0] if v.group(2)[0] in "\"'" else ""
            return v.group(1) + q + R + q

        return _TAGVALUE.sub(value, m.group(0))

    def keep_quoted(m):
        v = m.group(2)
        q = v[0] if v[0] in "\"'" else ""
        return m.group(0) if v.strip("\"'") in ("", R) else m.group(1) + q + R + q

    t = sub(_HDR, lambda m: m.group(1) + m.group(2) + R, text)
    t = sub(_HDRKEY, lambda m: m.group(1) + m.group(2) + R, t)
    t = sub(_JSON, lambda m: m.group(0) if m.group(2) in ('""', '"' + R + '"') else m.group(1) + '"' + R + '"', t)
    t = sub(_ESCJSON, keep_done, t)
    t = sub(_XML, lambda m: m.group(0) if m.group(3) == R else m.group(1) + R, t)
    t = _TAG.sub(tag, t)
    t = sub(_QHDR, lambda m: m.group(0) if m.group(3) == R else m.group(1) + R, t)
    for rx in (_CURL_B, _CURL_U, _QUOTED):
        t = sub(rx, keep_quoted, t)
    t = sub(_USERINFO, lambda m: m.group(1) + R, t)
    t = sub(_WSPROTO, lambda m: m.group(0) if m.group(2) == R else m.group(1) + R, t)
    t = sub(_URLJSON, lambda m: m.group(0) if m.group(2) == R else m.group(1) + R, t)
    t = sub(_MULTIPART, keep_done, t)
    t = sub(_FORM, keep_done, t)
    t = sub(_PARAM, keep_done, t)
    t = sub(_PATH, lambda m: m.group(1) + R, t)
    t = sub(_AWS, R, t)
    t = sub(_BEARER, lambda m: m.group(1) + " " + R, t)
    t = sub(_JWT, R, t)
    return t, n


def known_secrets(fdir):
    """(name, value) pairs from the engagement's secrets/<slug>* env files, to prove none survives a pin."""
    parts = os.path.abspath(fdir).split(os.sep)
    if "engagements" not in parts[:-1]:
        return []
    i = len(parts) - 1 - parts[::-1].index("engagements")
    sdir = os.path.join(os.sep.join(parts[:i]) or os.sep, "secrets")
    out = []
    try:
        names = [x for x in os.listdir(sdir) if re.match(re.escape(parts[i + 1]) + r"(?![A-Za-z0-9])", x)]
    except (OSError, IndexError):
        return out
    for x in names:
        p = os.path.join(sdir, x)
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"\s*(?:export\s+)?([A-Za-z0-9_]*(?:PASS|TOKEN|SECRET|KEY|COOKIE|SESSION|AUTH|OTP)[A-Za-z0-9_]*)"
                             r"\s*=\s*(.*)", line, re.I)
                v = m.group(2).strip().strip("'\"") if m else ""
                if len(v) >= 6:
                    out.append((m.group(1), v))
    return out


def _forms(value):
    """The value, URL-encoded, and as it reads inside base64 at each of the three byte alignments."""
    out = {value, urllib.parse.quote(value, safe="")}
    raw = value.encode("utf-8", errors="surrogateescape")
    for offset in range(3):
        # drop the characters that also carry bits of the neighbouring bytes
        core = base64.b64encode(b"\0" * offset + raw).decode()[(0, 2, 3)[offset]:(offset + len(raw)) * 8 // 6]
        if len(core) >= 8:
            out |= {core, core.translate(str.maketrans("+/", "-_"))}
    return out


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


def _read(path):
    with open(path, "rb") as f:
        return f.read().decode("utf-8", errors="surrogateescape")


_CREDENTIAL_LINE = re.compile(_PRE + r"(?:" + _HDR_NAMES + r"))[ \t]*:", re.I | re.M)


def anonymous(request_text):
    """True when the request carries no credential this module recognises."""
    return R not in request_text and not _CREDENTIAL_LINE.search(request_text) and not redact(request_text)[1]


def pin(fdir, role, req, resp, note="", caido_id=None, identity=None, marker=None):
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    for s in (req, resp):
        if not os.path.isfile(s):
            raise FileNotFoundError(s)
    m = load(fdir) or {"finding": os.path.basename(os.path.abspath(fdir)), "evidence_version": 0, "rows": []}
    num = max([r.get("n", 0) for r in m["rows"]] + [0]) + 1
    row = {"n": num, "role": role}
    total = 0
    copies = []
    known = known_secrets(fdir)
    for kind, src in (("request", req), ("response", resp)):
        raw = _read(src)
        red, n = redact(raw)
        if marker and marker in raw and marker not in red:
            raise ValueError("the marker is redacted in the copy: use a marker that is not a credential")
        if kind == "request":
            row["identity"] = identity or ("anon" if anonymous(raw) else "")
        plain = urllib.parse.unquote(red)
        for name, value in known:
            if any(x in red or x in plain for x in _forms(value)):
                raise ValueError(f"known secret {name} survives redaction in {os.path.basename(src)}: nothing pinned")
        for name, value in known:
            if value in (note or "") or value in (marker or ""):
                raise ValueError(f"known secret {name} in --note or --marker: nothing pinned")
        rel = os.path.join(RAW, f"{num:02d}-{role}-{kind}{os.path.splitext(src)[1] or '.txt'}")
        copies.append((rel, red))
        total += n
        row[kind] = rel
        row["source_" + kind] = os.path.basename(src)
    os.makedirs(os.path.join(fdir, RAW), exist_ok=True)
    for kind, (rel, red) in zip(("request", "response"), copies):
        with open(os.path.join(fdir, rel), "wb") as f:
            f.write(red.encode("utf-8", errors="surrogateescape"))
        row[kind + "_sha256"] = sha256(os.path.join(fdir, rel))
    row.update(note=note or "", caido_id=caido_id, redactions=total,
               pinned_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    m["rows"].append(row)
    if marker:
        m["marker"] = marker
    m["evidence_version"] = int(m.get("evidence_version", 0)) + 1
    save(fdir, m)
    return m, row


def identity_of(fdir, row):
    """Identity label of a row: the pinned one, "anon", or "?" for an unlabelled credential."""
    if row.get("identity"):
        return row["identity"]
    try:
        return "anon" if anonymous(_read(os.path.join(fdir, row["request"]))) else "?"
    except (OSError, KeyError):
        return "?"


def _contrast(fdir, m):
    """Errors when the control does not differ from the proof, or the marker does not discriminate."""
    errs = []
    rows = m.get("rows") or []
    proofs = [r for r in rows if r.get("role") == "proof"]
    controls = [r for r in rows if r.get("role") == "control"]
    for c in controls:
        for p in proofs:
            if c.get("response_sha256") == p.get("response_sha256"):
                errs.append(f"row {c.get('n')}: control response is identical to the proof response (row {p.get('n')})")
            ids = (c.get("identity"), p.get("identity"))
            if c.get("request_sha256") == p.get("request_sha256") and not (all(ids) and ids[0] != ids[1]):
                errs.append(f"row {c.get('n')}: control request is identical to the proof request (row {p.get('n')}); "
                            "if only the credentials differ, pin both with --identity")
    marker = m.get("marker")
    if marker:
        def has(r):
            try:
                return marker in _read(os.path.join(fdir, r["response"]))
            except (OSError, KeyError):
                return False
        if not any(has(r) for r in proofs):
            errs.append(f"marker {marker!r} is in no proof response")
        errs += [f"row {r.get('n')}: marker {marker!r} is also in the control response" for r in controls if has(r)]
    return errs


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
    errs += _contrast(fdir, m)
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
