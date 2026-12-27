"""HTML rendering. Every file-derived value goes through esc(); no inline JS/CSS, no external assets."""
import html
import re

from . import data

PAGES = [("index.html", "Home"), ("findings.html", "Findings"), ("engagements.html", "Engagements"),
         ("coverage.html", "Coverage"), ("traffic.html", "Traffic")]


def esc(v):
    return html.escape("" if v is None else str(v), quote=True)


def md_inline(s):
    """Escape first, then allow only `code` and **bold** from the escaped text."""
    s = esc(s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)


def page(title, active, body, extra_head=""):
    nav = "".join(f'<a href="{h}"{" class=cur" if h == active else ""}>{esc(n)}</a>' for h, n in PAGES)
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{esc(title)} - bb dash</title><link rel="stylesheet" href="static/style.css">{extra_head}</head>'
            f'<body><header><b class="brand">bb dash</b><nav>{nav}</nav></header><main>{body}</main>'
            f'<footer>read-only local view; generated from repo files</footer>'
            f'<script src="static/app.js" defer></script></body></html>')


def badge(text, cls=""):
    return f'<span class="badge {esc(cls)}">{esc(text)}</span>'


def table(head, rows, cls=""):
    th = "".join(f"<th>{esc(h)}</th>" for h in head)
    return f'<div class="tw"><table class="{cls}"><thead><tr>{th}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'


def home():
    q = data.queue()
    parts = ["<h1>Home</h1>"]
    c = data.counts(data.log_days()[0]) if data.log_days() else None
    if c:
        parts.append(f'<h2>Proxylog {esc(c["day"])}</h2><div class="tiles">'
                     + "".join(f'<div class="tile {cls}"><b>{v}</b><span>{esc(k)}</span></div>' for k, v, cls in [
                         ("requests", c["requests"], ""), ("enforcer blocks", c["blocks"], "warn" if c["blocks"] else ""),
                         ("enforcer 429", c["rate_limited"], "warn" if c["rate_limited"] else ""),
                         ("target 429", c["target_429"], "bad" if c["target_429"] else ""), ("errors", c["errors"], "")])
                     + "</div>")
    act = data.active_list()
    parts.append("<h2>Active engagements</h2><p>" + (" ".join(badge(a, "ok") for a in act) or "none") + "</p>")
    parts.append(f'<h2>Submit queue</h2><p class="muted">{md_inline(q["header"])} (file age {esc(data.fmt_age(q["mtime"]))})</p>')
    want = ("action", "unblocked", "still blocked", "unblock cond", "changes")
    for s in q["sections"]:
        t = s["title"]
        if not t.lower().startswith(want):
            continue
        cls = "bad" if t.lower().startswith("action") and s["items"] and s["items"][0] != "none" else ""
        lis = "".join(f"<li>{md_inline(i)}</li>" for i in s["items"]) or "<li>none</li>"
        parts.append(f'<section class="card {cls}"><h3>{esc(t)} <small>({len(s["items"])})</small></h3><ul>{lis}</ul></section>')
    return page("Home", "index.html", "".join(parts))


def findings():
    """status / report_state / l_level / verification come from findings/<id>/finding.yaml ("-" = no file,
    empty = unknown); queue = the finding's section in notes/submit-queue.md."""
    fs = data.findings()
    rows = []
    for f in fs:
        sev = f["sev"]
        sevs = (sev[:40] + "...") if len(sev) > 40 else sev
        st = f["status"] or ("?" if f["has_yaml"] else "-")
        txt = " ".join([f["id"], f["slug"], f["title"], st, f["report_state"], f["l_level"], f["verification"],
                        f["queue"], sev]).lower()
        rows.append(f'<tr data-text="{esc(txt)}" data-status="{esc(st)}"><td><code>{esc(f["id"])}</code></td>'
                    f'<td>{esc(f["platform"])}<br><small>{esc(f["program"])}</small></td>'
                    f'<td class="wrap" title="{esc(f["path"])}">{esc(f["title"])}</td><td>{esc(sevs)}</td>'
                    f'<td>{badge(st, "st-" + st)}</td><td>{esc(f["report_state"])}</td><td>{esc(f["l_level"])}</td>'
                    f'<td>{esc(f["verification"])}</td><td>{badge(f["queue"], "st-" + f["queue"])}</td>'
                    f'<td>{esc(data.fmt_age(f["dupcheck"]))}</td></tr>')
    statuses = sorted({f["status"] or ("?" if f["has_yaml"] else "-") for f in fs})
    sel = '<option value="">all statuses</option>' + "".join(f'<option>{esc(s)}</option>' for s in statuses)
    bar = (f'<div class="bar"><input id="q" type="search" placeholder="filter text" data-filter="#ft">'
           f'<select id="st" data-filter-status="#ft">{sel}</select><span id="cnt" class="muted"></span></div>')
    return page("Findings", "findings.html", f"<h1>Findings ({len(rows)})</h1>{bar}"
                '<p class="muted">status, report, L and verification from finding.yaml (tools/finding-lint); '
                'queue = section in notes/submit-queue.md.</p>'
                + table(["id", "program", "title", "severity", "status", "report", "L", "verification", "queue",
                         "dupcheck age"], rows, "filterable").replace("<table", '<table id="ft"', 1))


def engagements():
    rows = []
    for e in data.engagements():
        rows.append(f'<tr data-text="{esc(e["slug"].lower())}"><td><code>{esc(e["slug"])}</code></td><td>{esc(e["platform"])}</td>'
                    f'<td>{esc("?" if e["hosts"] is None else e["hosts"])}</td>'
                    f'<td>{badge("active", "ok") if e["active"] else badge("no")}</td>'
                    f'<td>{esc(data.fmt_date(e["mtime"]))}</td><td>{e["findings"]}</td></tr>')
    bar = '<div class="bar"><input type="search" placeholder="filter" data-filter="#et"></div>'
    return page("Engagements", "engagements.html", f"<h1>Engagements ({len(rows)})</h1>{bar}"
                + table(["engagement", "platform", "in-scope hosts", "active", "last modified", "findings"], rows).replace("<table", '<table id="et"', 1))


def coverage():
    parts = ["<h1>Coverage</h1><p class='muted'>surface x class from work/coverage.tsv. "
             "<span class='o-bad'>!</span> = negative outcome without evidence-ref (does not count).</p>"
             '<div class="bar"><input type="search" placeholder="filter engagement" data-filter-blocks=".cov"></div>']
    sev_rank = {"reported": 5, "needs_follow_up": 4, "no_issue_found": 2, "ruled_out": 2, "not_applicable": 1}
    for e in data.coverage():
        rows = e["rows"]
        surfaces = sorted({r["surface"] for r in rows})
        classes = sorted({r["class"] for r in rows})
        cell = {}
        for r in rows:
            k = (r["surface"], r["class"])
            old = cell.get(k)
            if old is None or (old["noev"] and not r["noev"]) or sev_rank.get(r["outcome"], 0) >= sev_rank.get(old["outcome"], 0):
                cell[k] = r
        noev = sum(1 for r in rows if r["noev"])
        head = "<th>surface</th>" + "".join(f'<th class="rot"><span>{esc(c)}</span></th>' for c in classes)
        body = []
        for s in surfaces:
            tds = []
            for c in classes:
                r = cell.get((s, c))
                if not r:
                    tds.append("<td></td>")
                    continue
                mark = "!" if r["noev"] else ("?" if r["bad"] else "")
                tds.append(f'<td class="o-{esc(r["outcome"].split(":")[0].replace("waived", "not_applicable")) if not r["bad"] else "bad"}{" noev" if r["noev"] else ""}" '
                           f'title="{esc(r["outcome"])} | {esc(r["evidence"] or "NO EVIDENCE")} | {esc(r["date"])}">{mark}</td>')
            body.append(f'<tr><th class="wrap">{esc(s)}</th>{"".join(tds)}</tr>')
        warn = f' {badge(str(noev) + " without evidence", "bad")}' if noev else ""
        parts.append(f'<details class="cov card" data-text="{esc(e["slug"].lower())}"><summary><code>{esc(e["slug"])}</code> '
                     f'<small>{len(rows)} rows, {len(surfaces)} surfaces</small>{warn}</summary>'
                     f'<div class="tw"><table class="matrix"><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div></details>')
    parts.append('<p class="legend">' + "".join(f'<span class="o-{o}">{o}</span>' for o in
                 ("reported", "needs_follow_up", "no_issue_found", "ruled_out", "not_applicable")) + "</p>")
    return page("Coverage", "coverage.html", "".join(parts))


def traffic(params=None):
    params = params or {}
    days = data.log_days()
    day = params.get("day") or (days[0] if days else "")
    try:
        n = int(params.get("n") or 200)
    except ValueError:
        n = 200
    eng, host, st = params.get("eng", ""), params.get("host", ""), params.get("status", "")
    rows = data.traffic(day, n, eng, host, st)
    opts = "".join(f'<option{" selected" if d == day else ""}>{esc(d)}</option>' for d in days[:60])
    form = (f'<form class="bar" method="get" action="traffic.html"><select name="day">{opts}</select>'
            f'<input name="n" value="{esc(n)}" size="4" title="last N lines"><input name="eng" value="{esc(eng)}" placeholder="engagement">'
            f'<input name="host" value="{esc(host)}" placeholder="host"><input name="status" value="{esc(st)}" placeholder="status / block / error">'
            f'<button>show</button></form>')
    trs = []
    for r in rows:
        cls = "t-block" if r["ev"] == "block" and r["status"] != 429 else "t-429" if r["status"] == 429 else "t-err" if r["ev"] == "error" else ""
        trs.append(f'<tr class="{cls}" data-text="{esc((r["eng"] + " " + r["host"] + " " + str(r["status"]) + " " + r["ev"] + " " + r["url"]).lower())}">'
                   f'<td>{esc(r["ts"][11:19])}</td><td>{esc(r["ev"])}</td><td>{esc(r["status"])}</td><td>{esc(r["method"])}</td>'
                   f'<td>{esc(r["eng"])}</td><td class="wrap url">{esc(r["host"])}<br><small>{esc(r["url"])}</small>'
                   f'{"<br><small class=muted>" + esc(r["reason"]) + "</small>" if r["reason"] else ""}</td></tr>')
    bar = '<div class="bar"><input type="search" placeholder="filter shown rows (client-side)" data-filter="#tt"></div>'
    return page("Traffic", "traffic.html", f"<h1>Traffic {esc(day)} <small>({len(rows)} newest first)</small></h1>{form}{bar}"
                + table(["time (UTC)", "event", "status", "method", "engagement", "host / url"], trs, "traffic").replace("<table", '<table id="tt"', 1))


ROUTES = {"index.html": lambda p: home(), "findings.html": lambda p: findings(), "engagements.html": lambda p: engagements(),
          "coverage.html": lambda p: coverage(), "traffic.html": traffic}
