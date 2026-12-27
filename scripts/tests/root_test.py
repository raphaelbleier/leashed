#!/usr/bin/env python3
"""LEASHED_ROOT: tools run from one checkout against a second root. Offline, stdlib only.

The tools are copied into a scratch checkout whose engagements/, active/, notes/ and findings/ are
unreadable and unwritable, so any use of the checkout instead of LEASHED_ROOT fails.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DATA_DIRS = ("engagements", "active", "notes", "findings", "secrets")


def snapshot(top):
    return sorted((str(p.relative_to(top)), p.lstat().st_mtime_ns) for p in top.rglob("*"))


class Root(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        self.code, self.root, self.data = tmp / "code", tmp / "root", tmp / "data"
        shutil.copytree(REPO / "tools", self.code / "tools", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(REPO / "examples" / "engagement-example", self.root / "engagements" / "second-co")
        (self.root / "active").mkdir()
        (self.root / "active" / "second-co").symlink_to("../engagements/second-co")
        for name in DATA_DIRS:
            (self.code / name).mkdir()
            (self.code / name).chmod(0)
        self.addCleanup(lambda: [(self.code / n).chmod(0o700) for n in DATA_DIRS])
        self.before = snapshot(self.code / "tools")

    def run_tool(self, name, *args, code=0):
        env = dict(os.environ, LEASHED_ROOT=str(self.root), LEASHED_DATA=str(self.data),
                   LEASHED_PROXYLOG=str(REPO / "examples" / "proxylog"), PYTHONDONTWRITEBYTECODE="1")
        for key in ("BB_ROOT", "LEASHED_DASH_ROOT", "OOB_URL", "OOB_SECRET"):
            env.pop(key, None)
        first = (self.code / "tools" / name).read_text().splitlines()[0]
        run = [sys.executable, "-B"] if "python" in first else ["bash"]
        p = subprocess.run([*run, str(self.code / "tools" / name), *args], capture_output=True, text=True,
                           env=env, cwd=str(self.data.parent), timeout=60)
        out = p.stdout + p.stderr
        self.assertEqual(p.returncode, code, out)
        self.assertNotIn("PermissionError", out)
        return out

    def tearDown(self):
        self.assertEqual(snapshot(self.code / "tools"), self.before, "the checkout was written to")

    def test_reads_and_writes_the_second_root(self):
        self.assertIn("webhook settings", self.run_tool("coverage-gaps", "second-co", code=1))
        self.run_tool("jswatch", "second-co", "--from-dir", str(REPO / "examples" / "js"), "--no-jsluice", "--no-sourcemaps")
        self.assertTrue(list((self.root / "engagements" / "second-co" / "work").glob("jswatch-*.md")))
        self.assertIn("closed report", self.run_tool("lessons", "build"))
        self.assertTrue((self.root / "notes" / "lessons.md").exists())
        self.run_tool("dash", "build", "--out", str(self.data / "dash"))
        self.assertIn("second-co", (self.data / "dash" / "engagements.html").read_text())

    def test_finding_lint_and_gadgets(self):
        self.assertIn("engagements/second-co/findings/ex-001", self.run_tool("finding-lint", "--all"))
        (self.root / "notes").mkdir()
        shutil.copy(REPO / "examples" / "primitives-example.md", self.root / "notes" / "primitives.md")
        self.assertIn("token-leak", self.run_tool("gadget-index", "--pairs"))

    def test_oob_reads_the_engagement_of_the_second_root(self):
        out = self.run_tool("oob", "new", "--engagement", "second-co", "--finding", "f1", code=1)
        self.assertIn("oob is off for second-co", out)
        self.assertNotIn("No such file", out)

    def test_shell_tool(self):
        self.assertIn(f"{self.root}/active/", self.run_tool("check-chain.sh", code=2))


if __name__ == "__main__":
    unittest.main()
