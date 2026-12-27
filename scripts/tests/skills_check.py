#!/usr/bin/env python3
"""Offline checks for skills/: frontmatter, references to skills and tools, burst size."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAX_BURST = 20
# Named in docs/skills.md and docs/operating-rules.md as not published; tools/list and tools/call are MCP methods.
UNPUBLISHED = {"bb-session", "mail-latest", "sms-latest", "notify-human", "report-status", "submit-watch", "list", "call"}
SKILL_REF = re.compile(r"(?<![\w/-])((?:hunt|web2)-[a-z0-9-]+|security-arsenal)")
TOOL_REF = re.compile(r"(?<!notes/)\btools/([A-Za-z0-9_-]+(?:\.(?:sh|py))?)")
BURST = re.compile(
    r"range\((\d+)\)|seq 1 (\d+)|requestsPerConnection=(\d+)|\bN\s*(?:=|>|≤)\s*~?(\d+)"
    r"|(?:[Ff]ire|[Ss]end|[Bb]urst of)\s+(?:at most\s+)?~?(\d+)\+?\s+(?:concurrent|parallel|simultaneous)"
)


def check(root):
    skills = {p.parent.name: p for p in sorted(root.glob("skills/*/SKILL.md"))}
    known = set(skills) | {p.parent.name for p in root.glob("third_party/*/*/**/SKILL.md")}
    errors = []
    for name, path in skills.items():
        text = path.read_text(encoding="utf-8")
        front = re.match(r"---\n(.*?)\n---\n", text, re.S)
        if not front:
            errors.append(f"{name}: no frontmatter")
        else:
            if not re.search(rf"^name: {re.escape(name)}$", front[1], re.M):
                errors.append(f"{name}: frontmatter name differs from directory")
            if not re.search(r"^description: \S", front[1], re.M):
                errors.append(f"{name}: no description")
        for match in BURST.finditer(text):
            if int(next(g for g in match.groups() if g)) > MAX_BURST:
                errors.append(f"{name}: burst above {MAX_BURST}: {match[0]!r}")
    docs = [root / "docs/skills.md", root / "docs/operating-rules.md"]
    for path in [*skills.values(), *docs]:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(root)
        for ref in sorted(set(SKILL_REF.findall(text)) - known):
            errors.append(f"{rel}: unknown skill {ref}")
        for tool in sorted(set(TOOL_REF.findall(text)) - UNPUBLISHED):
            if not (root / "tools" / tool).exists():
                errors.append(f"{rel}: unknown tool tools/{tool}")
    listed = (root / "docs/skills.md").read_text(encoding="utf-8")
    errors += [f"docs/skills.md: {name} not listed" for name in skills if f"| {name} |" not in listed]
    return errors


if __name__ == "__main__":
    # self-check: the patterns must still catch what they exist for
    assert BURST.search("for i in range(30):") and BURST.search("start with N = 30") and BURST.search("Fire ~30 concurrent")
    assert SKILL_REF.findall("see `hunt-nothing`") == ["hunt-nothing"]
    problems = check(ROOT)
    print("\n".join(problems) or "skills ok")
    sys.exit(bool(problems))
