#!/usr/bin/env python3
"""Write engagements/<slug>/identity.json: the User-Agent and headers a program
requires on every request. The scope guard hooks refuse HTTP tooling in an
engagement that has no identity.json, so a missing entry fails closed.

Also lowers scope.yaml's rate_limit_rps to the program's automatedTooling
limit (Intigriti) when that is stricter.
"""
import json, os, pathlib, re, sys

ROOT = pathlib.Path(os.environ.get("LEASHED_ROOT") or pathlib.Path(__file__).resolve().parent.parent)
RAW, ENG = ROOT / "programs/_raw", ROOT / "engagements"
USER = {"intigriti": os.environ.get("LEASHED_HANDLE_IT", "your-handle"), "yeswehack": os.environ.get("LEASHED_HANDLE_YWH", "your-handle")}


def fill(s, user):
    s = (s or "").strip()
    s = re.sub(r"^User-Agent:\s*", "", s, flags=re.I)
    return re.sub(r"<username>|\{username\}|\{\{\s*your_username\s*\}\}", user, s, flags=re.I) or None


def write(slug, ua, headers, rps=None):
    d = ENG / slug
    if not d.is_dir():
        print(f"  skip  {slug} (no folder)")
        return
    (d / "identity.json").write_text(json.dumps(
        {"user_agent": ua, "headers": headers}, indent=1) + "\n")
    print(f"  write {slug:<45} UA={ua!r} headers={headers}")
    if rps:
        sc = d / "scope.yaml"
        s = sc.read_text()
        m = re.search(r"rate_limit_rps:\s*([\d.]+)", s)
        if m and float(m.group(1)) > rps:
            sc.write_text(s[:m.start(1)] + str(rps) + s[m.end(1):])
            print(f"        rate_limit_rps {m.group(1)} -> {rps}")


def main():
    need = [RAW / "intigriti-testing-requirements.json", RAW / "yeswehack-picked.json"]
    if "-h" in sys.argv or "--help" in sys.argv or not all(p.exists() for p in need):
        sys.exit(__doc__ + "\nInputs (API snapshots you saved): " + ", ".join(str(p) for p in need))
    for h, tr in json.loads((RAW / "intigriti-testing-requirements.json").read_text()).items():
        u = USER["intigriti"]
        hdr = fill(tr.get("requestHeader"), u)
        write("intigriti-" + h, fill(tr.get("userAgent"), u), [hdr] if hdr else [],
              tr.get("automatedTooling"))
    for p in json.loads((RAW / "yeswehack-picked.json").read_text()):
        if not p.get("err"):
            write("ywh-" + p["s"][:40], fill(p.get("ua"), USER["yeswehack"]), [])


if __name__ == "__main__":
    main()
