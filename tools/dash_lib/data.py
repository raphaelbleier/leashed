"""Read-only data adapters for the dashboard. Never touches secrets/, never uses the network."""
import ast
import datetime
import glob
import json
import os
LEASHED_DATA = os.environ.get("LEASHED_DATA", "./data")
import re
import time

from . import fyaml

ROOT = os.environ.get("LEASHED_DASH_ROOT") or os.environ.get("LEASHED_ROOT") or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ENG = os.path.join(ROOT, "engagements")
ACTIVE = os.path.join(ROOT, "active")
PROXYLOG = (LEASHED_DATA + "/proxylog")
PLAT = {"h1": "HackerOne", "bc": "Bugcrowd", "ywh": "YesWeHack", "intigriti": "Intigriti", "hp": "HackenProof"}
OUTCOMES = {"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}
NEGATIVE = {"no_issue_found", "ruled_out", "not_applicable"}
SECRET_Q = re.compile(r"((?:token|key|secret|session|auth|code|pass(?:word)?|sig(?:nature)?|jwt|cookie)[a-z_]*=)[^&#\s]+", re.I)


def read_text(path, limit=2_000_000):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return None


def slugs():
    try:
        return sorted(d for d in os.listdir(ENG) if os.path.isdir(os.path.join(ENG, d)) and not d.startswith("."))
    except OSError:
        return []


def platform_of(slug):
    return PLAT.get(slug.split("-", 1)[0], slug.split("-", 1)[0])


def active_slugs():
    out = set()
    try:
        for n in os.listdir(ACTIVE):
            p = os.path.join(ACTIVE, n)
            if os.path.islink(p):
                out.add(os.path.basename(os.path.realpath(p)))
    except OSError:
        pass
    return out


def _flow_count(t):
    """Count items of a YAML flow list body (text after '['), quote-aware, up to the closing ']'."""
    n, cur, q = 0, "", None
    for ch in t:
        if q:
            if ch == q:
                q = None
            else:
                cur += ch
        elif ch in "\"'":
            q = ch
            cur += "x"
        elif ch == "]":
            break
        elif ch == ",":
            n += 1 if cur.strip() else 0
            cur = ""
        else:
            cur += ch
    return n + (1 if cur.strip() else 0)


def scope_hosts(slug):
    """Count entries under in_scope: of scope.yaml (block and flow style; hand-rolled, stdlib only)."""
    txt = read_text(os.path.join(ENG, slug, "scope.yaml"))
    if not txt:
        return None
    lines = txt.splitlines()
    n, inside = 0, False
    for i, line in enumerate(lines):
        m = re.match(r"^in_scope:\s*(.*)$", line)
        if m:
            inside = True
            rest = re.sub(r"\s+#.*$", "", m.group(1)).strip()
            if rest.startswith("["):
                body = rest[1:]
                j = i
                while "]" not in body and j + 1 < len(lines):  # multi-line flow list
                    j += 1
                    body += " " + re.sub(r"\s+#.*$", "", lines[j])
                return _flow_count(body)
            continue
        if inside:
            if re.match(r"^\S", line) and not line.startswith("#"):
                break
            if re.match(r"^\s*-\s+\S", line):
                n += 1
    return n


def last_modified(slug):
    """Newest mtime of files under the engagement (bounded walk, skips caches)."""
    best = 0.0
    base = os.path.join(ENG, slug)
    count = 0
    for dp, dn, fn in os.walk(base):
        dn[:] = [d for d in dn if d not in ("__pycache__", "node_modules", ".git", ".playwright-cli")]
        for f in fn:
            m = mtime(os.path.join(dp, f))
            if m and m > best:
                best = m
            count += 1
            if count > 20000:
                return best or None
    return best or None


# --- submit-watch KNOWN dict via ast (never executed) ---
def _lit(node):
    if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "dict" and not node.args:
        return {k.arg: _lit(k.value) for k in node.keywords if k.arg}
    if isinstance(node, ast.Dict):
        return {_lit(k): _lit(v) for k, v in zip(node.keys, node.values)}
    return ast.literal_eval(node)


def known():
    src = read_text(os.path.join(ROOT, "tools", "submit-watch"), 5_000_000)
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "KNOWN" for t in node.targets):
            try:
                return _lit(node.value)
            except (ValueError, TypeError):
                return {}
    return {}


# --- submit queue ---
def queue():
    txt = read_text(os.path.join(ROOT, "notes", "submit-queue.md"))
    secs, cur, header = [], None, ""
    for line in txt.splitlines():
        if line.startswith("# ") and not header:
            header = line[2:]
        elif line.startswith("## "):
            cur = {"title": line[3:].strip(), "items": []}
            secs.append(cur)
        elif cur is not None and line.startswith("- "):
            cur["items"].append(line[2:].strip())
        elif cur is None and line.strip() and header:
            header += " | " + line.strip()
    return {"header": header, "sections": secs, "mtime": mtime(os.path.join(ROOT, "notes", "submit-queue.md"))}


def queue_state():
    """finding id -> action|ready|blocked (from backticked id at start of an item)."""
    out = {}
    for s in queue()["sections"]:
        t = s["title"].lower()
        st = "action" if t.startswith("action") else "ready" if t.startswith("unblocked") else "blocked" if "blocked" in t else None
        if not st:
            continue
        for it in s["items"]:
            m = re.match(r"`([^`]+)`", it)
            if m:
                out[m.group(1)] = st
    return out


# --- findings ---
def first_heading(path):
    for line in read_text(path, 20000).splitlines():
        m = re.match(r"#{1,6}\s+(.+)", line)
        if m:
            return m.group(1).strip()
    return ""


def first_line(path):
    for line in read_text(path, 20000).splitlines():
        t = re.sub(r"^[#>\s*_`-]+", "", line).strip()
        if t:
            return t[:120]
    return ""


def findings():
    kn, qs = known(), queue_state()
    out, seen = [], set()

    def add(slug, fid, d):
        key = os.path.realpath(d)
        if key in seen or not os.path.isdir(d):
            return
        seen.add(key)
        k = kn.get(fid, {})
        title = ""
        for n in ("README.md", "readme.md", "README"):
            title = first_heading(os.path.join(d, n))
            if title:
                break
        title = title or k.get("title") or ""
        if not title.strip():  # any *.md heading, else first non-empty line, else the directory id
            mds = sorted(n for n in os.listdir(d) if n.lower().endswith(".md"))
            title = next((h for h in (first_heading(os.path.join(d, n)) for n in mds) if h), "") \
                or next((h for h in (first_line(os.path.join(d, n)) for n in mds) if h), "") or fid
        y = fyaml.read(d) or {}
        if y.get("title"):
            title = y["title"]
        note = y.get("note") or k.get("note", "")
        queue = qs.get(fid) or ("known" if k else "unlisted")
        if re.search(r"SUBMITTED", note) and not y:
            queue = "submitted"
        dm = mtime(os.path.join(d, "dupcheck.txt"))
        out.append({"id": fid, "slug": slug, "platform": y.get("platform") or platform_of(slug),
                    "program": y.get("program") or slug.split("-", 1)[-1],
                    "title": title, "sev": y.get("severity") or k.get("sev", ""), "queue": queue, "note": note,
                    "status": y.get("status", ""), "report_state": y.get("report_state", ""),
                    "l_level": y.get("l_level", ""), "verification": y.get("verification", ""), "has_yaml": bool(y),
                    "dupcheck": dm, "path": os.path.relpath(d, ROOT)})

    for slug in slugs():
        fd = os.path.join(ENG, slug, "findings")
        try:
            names = sorted(os.listdir(fd))
        except OSError:
            continue
        for n in names:
            if n.startswith(".") or n in ("__pycache__", "evidence"):
                continue
            add(slug, n, os.path.join(fd, n))
        ev = os.path.join(fd, "evidence")  # findings/evidence/<id>/ that carry a finding.yaml
        for n in (sorted(os.listdir(ev)) if os.path.isdir(ev) else []):
            if os.path.isfile(fyaml.path_of(os.path.join(ev, n))):
                add(slug, n, os.path.join(ev, n))
    for fid, k in kn.items():  # KNOWN entries with an explicit path (e.g. findings/evidence/<id>)
        if k.get("path"):
            m = re.match(r"engagements/([^/]+)/", k["path"])
            if m:
                add(m.group(1), fid, os.path.join(ROOT, k["path"]))
    return sorted(out, key=lambda f: (f["slug"], f["id"]))


# --- engagements ---
def engagements():
    act, fc = active_slugs(), {}
    for f in findings():
        fc[f["slug"]] = fc.get(f["slug"], 0) + 1
    return [{"slug": s, "platform": platform_of(s), "hosts": scope_hosts(s), "active": s in act,
             "mtime": last_modified(s), "findings": fc.get(s, 0)} for s in slugs()]


# --- coverage ---
def coverage():
    out = []
    for s in slugs():
        p = os.path.join(ENG, s, "work", "coverage.tsv")
        if not os.path.exists(p):
            continue
        rows = []
        for n, line in enumerate(read_text(p).splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            c = [x.strip() for x in line.split("\t")] + [""] * 5
            if n == 1 and c[0].lower() == "surface":
                continue
            o = c[2].lower()
            rows.append({"surface": c[0], "class": c[1], "outcome": o, "evidence": c[3], "date": c[4],
                         "bad": o not in OUTCOMES and not (o.startswith("waived:") and o[7:].strip()),
                         "noev": c[2].lower() in NEGATIVE and not c[3]})
        out.append({"slug": s, "rows": rows})
    return out


# --- proxylog ---
def log_days():
    return sorted((os.path.basename(p)[6:-6] for p in glob.glob(os.path.join(PROXYLOG, "proxy-*.jsonl"))), reverse=True)


def _day_path(day):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day or ""):
        return None
    p = os.path.join(PROXYLOG, f"proxy-{day}.jsonl")
    return p if os.path.exists(p) else None


_cnt = {}


def counts(day):
    p = _day_path(day)
    if not p:
        return None
    st = os.stat(p)
    key = (p, st.st_size, st.st_mtime)
    if _cnt.get("key") == key:
        return _cnt["val"]
    req = blk = t429 = rl = err = 0
    with open(p, "rb") as f:
        for raw in f:
            try:
                d = json.loads(raw)
            except ValueError:
                continue
            ev, stt = d.get("ev"), d.get("status")
            if ev == "response":
                req += 1
                if stt == 429:
                    t429 += 1
            elif ev == "block":
                if stt == 429:
                    rl += 1
                else:
                    blk += 1
            elif ev == "error":
                err += 1
    val = {"day": day, "requests": req, "blocks": blk, "rate_limited": rl, "target_429": t429, "errors": err}
    _cnt.update(key=key, val=val)
    return val


def _tail_lines(path, max_bytes):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, size - max_bytes))
        data = f.read()
    lines = data.splitlines()
    return lines[1:] if size > max_bytes and lines else lines


def traffic(day, n=200, eng="", host="", status=""):
    p = _day_path(day)
    if not p:
        return []
    n = max(1, min(int(n), 2000))
    filt = bool(eng or host or status)
    lines = _tail_lines(p, 48_000_000 if filt else 1_000_000)
    out = []
    for raw in reversed(lines):
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        if d.get("ev") == "request":
            continue  # its response, block or error line follows
        if eng and eng.lower() not in str(d.get("engagement", "")).lower():
            continue
        if host and host.lower() not in str(d.get("host", "")).lower():
            continue
        if status and not (str(d.get("status", "")) == status or str(d.get("ev", "")) == status):
            continue
        url = SECRET_Q.sub(r"\1[redacted]", str(d.get("url", "")))
        out.append({"ts": d.get("ts", ""), "ev": d.get("ev", ""), "status": d.get("status", ""),
                    "method": d.get("method", ""), "host": d.get("host", ""), "url": url[:300],
                    "eng": d.get("engagement", ""), "reason": d.get("reason") or d.get("error") or ""})
        if len(out) >= n:
            break
    return out


def active_list():
    return sorted(active_slugs())


def fmt_age(ts):
    if not ts:
        return "none"
    d = (time.time() - ts) / 86400
    return f"{d:.0f}d" if d >= 1 else f"{d*24:.0f}h"


def fmt_date(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d") if ts else ""
