#!/usr/bin/env python3
"""Create one engagement folder per picked program, from the saved API snapshots.

Writes engagements/<slug>/scope.yaml (the authorization boundary the guards read)
and engagements/<slug>/rules.md (headers, account access, out-of-scope, grid).
Never overwrites an existing scope.yaml: that file is a human decision, and a
re-run must not silently widen or narrow a boundary someone already edited.
"""
import json, os, pathlib, re, sys

ROOT = pathlib.Path(os.environ.get("LEASHED_ROOT") or pathlib.Path(__file__).resolve().parent.parent)
ENG = ROOT / "engagements"

HOST = re.compile(r"^(?:https?://)?([A-Za-z0-9_.*-]+\.[A-Za-z]{2,}|\*\.[A-Za-z0-9_.-]+)")

def host_of(s: str):
    """Pull a hostname out of a scope entry. Returns None for non-web assets."""
    s = (s or "").strip()
    if not s or s.startswith("com.") or s.startswith("android") or " " in s[:40] and "." not in s[:40]:
        return None
    m = HOST.match(s)
    return m.group(1).lower() if m else None

def yaml_list(items):
    return "\n".join(f'  - "{i}"' for i in items) if items else "  []"

def write(slug, target, in_scope, out_scope, rps, notes, rules_md):
    d = ENG / slug
    d.mkdir(parents=True, exist_ok=True)
    sf = d / "scope.yaml"
    if sf.exists():
        print(f"  keep  {slug}/scope.yaml (already exists)")
    else:
        sf.write_text(
            "# Authorization boundary. The agent never writes this file.\n"
            f"# {notes}\n"
            f"target: {target}\n"
            f"in_scope:\n{yaml_list(in_scope)}\n"
            f"out_of_scope:\n{yaml_list(out_scope)}\n"
            "rules:\n"
            f"  rate_limit_rps: {rps}\n"
            "  allow_active: true\n"
            "  allow_exploit: true\n")
        print(f"  write {slug}/scope.yaml  ({len(in_scope)} hosts)")
    (d / "rules.md").write_text(rules_md)

def main():
    need = [ROOT / "programs/_raw/intigriti-picked.json", ROOT / "programs/_raw/yeswehack-picked.json"]
    if "-h" in sys.argv or "--help" in sys.argv or not all(p.exists() for p in need):
        sys.exit(__doc__ + "\nInputs (API snapshots you saved): " + ", ".join(str(p) for p in need))
    made = 0
    # ---- Intigriti ----
    for p in json.loads((ROOT / "programs/_raw/intigriti-picked.json").read_text()):
        if p.get("err"):
            continue
        slug = "intigriti-" + p["h"]
        hosts, others = [], []
        for a in p.get("assets", []):
            h = host_of(a.get("e") or "")
            (hosts if h else others).append(h or (a.get("e") or a.get("d") or "")[:70])
        hosts = sorted({h for h in hosts if h})
        target = f"https://{hosts[0]}" if hosts else ""
        rules = (f"# {p['name']} — Intigriti\n\n"
                 f"- URL: https://app.intigriti.com/researcher/program-redirect/{p['c']}/{p['h']}\n"
                 f"- Submissions: {p['sub']} total, {p['acc']} accepted "
                 f"({p['acc']/p['sub']*100:.1f}% accepted)\n"
                 f"- Average payout: {p.get('avg') or 'not disclosed'}\n\n"
                 "## In scope (from the program page)\n\n" + (p.get("inScope") or "-") + "\n\n"
                 "## Assets\n\n" + "\n".join(f"- `{h}`" for h in hosts) +
                 ("\n\nNon-web or unparsed assets:\n" + "\n".join(f"- {o}" for o in others if o) if others else "") +
                 "\n\n## Out of scope\n\n" + (p.get("outScope") or "-") + "\n\n"
                 "## FAQ / credentials\n\n" + (p.get("faq") or "-") + "\n\n"
                 "## Rules of engagement\n\n" + (p.get("roe") or "-") + "\n")
        write(slug, target, hosts, [], 2,
              f"Intigriti {p['name']}; see rules.md", rules)
        made += 1

    # ---- YesWeHack ----
    for p in json.loads((ROOT / "programs/_raw/yeswehack-picked.json").read_text()):
        if p.get("err"):
            continue
        slug = "ywh-" + p["s"][:40]
        hosts, others = [], []
        for sc in p.get("scopes", []):
            h = host_of(sc.get("s") or "")
            (hosts if h else others).append(h or (sc.get("s") or "")[:70])
        hosts = sorted({h for h in hosts if h})
        target = f"https://{hosts[0]}" if hosts else ""
        ua = p.get("ua") or "-"
        rules = (f"# {p['t']} — YesWeHack\n\n"
                 f"- URL: https://yeswehack.com/programs/{p['s']}\n"
                 f"- Reports so far: {p['rc']}\n"
                 f"- Bounty: {p['mn']}-{p['mx']}\n"
                 f"- **Mandatory identification:** `{ua}` — send it as User-Agent on every request.\n"
                 f"- VPN required: {p.get('vpn')}  |  restricted IPs: {p.get('restricted') or '-'}\n\n"
                 "## Account access\n\n" + (p.get("acc") or "-") + "\n\n"
                 "## Scopes\n\n" + "\n".join(f"- `{h}`" for h in hosts) +
                 ("\n\nNon-web or unparsed scopes:\n" + "\n".join(f"- {o}" for o in others if o) if others else "") +
                 "\n\n## Out of scope\n\n" + (p.get("oos") or "-") + "\n\n"
                 "## Non-qualifying\n\n" + (p.get("nq") or "-") + "\n\n"
                 f"## Reward grid\n\n```json\n{json.dumps(p.get('grid'), indent=1)}\n```\n")
        write(slug, target, hosts, [], 2,
              f"YesWeHack {p['t']}; identify with User-Agent {ua}", rules)
        made += 1
    print(f"\n{made} engagements prepared under {ENG}")

if __name__ == "__main__":
    sys.exit(main())
