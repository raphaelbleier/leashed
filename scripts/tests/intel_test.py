#!/usr/bin/env python3
"""Offline checks for advisory-feed --stack, jswatch stack collection, depconf-check, takeover-check
and authz-diff preconditions/--recheck. Run from the repo root: python3 scripts/tests/intel_test.py"""
import contextlib, gzip, importlib.machinery, importlib.util, io, json, os, pathlib, shutil, subprocess, sys, tempfile, unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[2]


def load(name):
    loader = importlib.machinery.SourceFileLoader("t_" + name.replace("-", "_"), str(ROOT / "tools" / name))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def run(mod, *argv):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(sys, "argv", ["tool", *argv]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = mod.main() or 0
        except SystemExit as e:
            code = e.code
    return code, out.getvalue() + err.getvalue() + (code if isinstance(code, str) else "")


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def put(self, rel, text):
        p = self.tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p


def osv(gid, cve, name, fixed, sev):
    return {"id": gid, "aliases": [cve], "summary": "sum " + gid, "database_specific": {"severity": sev, "cwe_ids": ["CWE-79"]},
            "affected": [{"package": {"ecosystem": "npm", "name": name},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


class Stack(Tmp):
    def setUp(self):
        super().setUp()
        self.m = load("advisory-feed")
        self.m.SRC = self.tmp / "noclone"
        self.sent = []
        self.kev = {"catalogVersion": "2026.01.01", "vulnerabilities": [{"cveID": "CVE-2026-0001"}]}
        self.stack = self.put("work/stack.tsv", "# h\nnext\t15.2.2\tnpm\tsecret-evidence-ref\nfixedpkg\t9.0.0\tnpm\tr\n"
                              "nover\t\tnpm\tr\nprod\t2.0\tcpe:2.3:a:vend:prod\tr\n")

    def http(self, url, data=None, headers=None):
        self.sent.append((url, data, headers))
        if url == self.m.KEV_URL:
            return json.dumps(self.kev).encode()
        if url == self.m.EPSS_URL:
            return gzip.compress(b"#model_version:x,score_date:2026-01-01\ncve,epss,percentile\n"
                                 b"CVE-2026-0001,0.01,0.1\nCVE-2026-0002,0.90,0.9\nCVE-2026-0003,0.50,0.8\n")
        if url == self.m.OSV_BATCH:
            ids = {"next": ["GHSA-bbbb", "GHSA-aaaa"], "fixedpkg": [], "nover": ["GHSA-cccc"]}
            return json.dumps({"results": [{"vulns": [{"id": i} for i in ids[q["package"]["name"]]]}
                                           for q in json.loads(data)["queries"]]}).encode()
        if url.startswith(self.m.OSV_VULN):
            gid = url.rsplit("/", 1)[1]
            return json.dumps({"GHSA-aaaa": osv(gid, "CVE-2026-0001", "next", "15.2.3", "LOW"),
                               "GHSA-bbbb": osv(gid, "CVE-2026-0002", "next", "15.2.4", "CRITICAL"),
                               "GHSA-cccc": osv(gid, "CVE-2026-0003", "nover", "2.0.0", "HIGH")}[gid]).encode()
        if url.startswith(self.m.NVD_URL):
            return json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": {
                "id": "CVE-2026-0009", "descriptions": [{"lang": "en", "value": "prod | bug"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}}}]}).encode()
        raise AssertionError("unexpected URL " + url)

    def go(self, *extra):
        with mock.patch.object(self.m, "http", self.http), mock.patch.object(self.m.time, "sleep", lambda s: None):
            return run(self.m, "--stack", str(self.stack), "--cache-dir", str(self.tmp / "cache"), *extra)

    def test_report(self):
        code, out = self.go()
        self.assertEqual(code, 0, out)
        rep = (self.tmp / "work/cve-triage.md").read_text()
        rows = [ln for ln in rep.splitlines() if ln.startswith("| ") and "CVE-" in ln]
        order = [ln.split("CVE-2026-")[1][:4] for ln in rows]
        self.assertEqual(order, ["0001", "0002", "0003", "0009"], rep)  # KEV first, then EPSS
        self.assertNotIn("fixedpkg", "".join(rows))
        self.assertIn("lead, version unconfirmed", rows[2])
        self.assertIn("15.2.3", rows[0])
        self.assertIn("never a finding", rep)
        self.assertIn("KEV 2026.01.01 (1 entries)", rep)
        wire = " ".join(f"{u} {d}" for u, d, _ in self.sent)
        self.assertNotIn("secret-evidence-ref", wire)
        self.assertIn("virtualMatchString=cpe%3A2.3%3Aa%3Avend%3Aprod%3A2.0", wire)

    def test_shared_cve_and_unscored_critical(self):
        advs = {"GHSA-1111": (["CVE-2026-0001"], "HIGH"), "GHSA-2222": (["CVE-2026-0001", "CVE-2026-0002"], "HIGH"),
                "GHSA-3333": (["CVE-2026-0002"], "HIGH"), "GHSA-4444": (["CVE-2026-0007"], "CRITICAL"),
                "GHSA-5555": (["CVE-2026-0003"], "LOW")}
        self.kev = {"vulnerabilities": [{"cveID": "CVE-2026-9999"}]}
        self.stack.write_text("next\t15.2.2\tnpm\tr\n")
        base = self.http

        def http(url, data=None, headers=None):
            if url == self.m.OSV_BATCH:
                return json.dumps({"results": [{"vulns": [{"id": i} for i in advs]}]}).encode()
            if url.startswith(self.m.OSV_VULN):
                gid = url.rsplit("/", 1)[1]
                adv = osv(gid, "", "next", "16.0.0", advs[gid][1])
                adv["aliases"] = advs[gid][0]
                return json.dumps(adv).encode()
            return base(url, data, headers)

        self.http = http
        code, out = self.go()
        self.assertEqual(code, 0, out)
        rows = [ln for ln in (self.tmp / "work/cve-triage.md").read_text().splitlines() if "GHSA-" in ln]
        ids = [ln.split("GHSA-")[1][:4] for ln in rows]
        # 2222 covers 1111 and 3333; the unscored critical stays above the scored low one
        self.assertEqual(ids, ["2222", "4444", "5555"])
        self.assertIn("CVE-2026-0002", rows[0])

    def test_daily_cache(self):
        self.go()
        n = len(self.sent)
        self.assertEqual(self.go()[0], 0)
        self.assertEqual(len(self.sent), n)
        self.assertEqual(self.go("--no-update")[0], 0)
        self.assertEqual(len(self.sent), n)

    def test_empty_kev_is_fatal(self):
        self.kev = {"vulnerabilities": []}
        code, out = self.go()
        self.assertNotEqual(code, 0)
        self.assertIn("KEV", out)
        self.assertFalse((self.tmp / "work/cve-triage.md").exists())


class Jswatch(Tmp):
    def setUp(self):
        super().setUp()
        self.m = load("jswatch")

    def test_from_dir_stack(self):
        root = self.tmp / "root"
        (root / "engagements/e1/work").mkdir(parents=True)
        self.put("root/engagements/e1/work/stack.tsv", "manual\t1.0\tcpe:2.3:a:v:manual\thand\nold\t1\tnpm\tjswatch:dead:sourcemap\n")
        self.put("in/a.js", "/*! somelib v1.2.3 */\nvar a=1;\n")
        self.put("in/b.js", "var b=2;\n")
        self.put("in/b.js.headers", "HTTP/1.1 200 OK\nSourceMap: maps/b.map\n")
        self.put("in/maps/b.map", json.dumps({"version": 3, "sources": [
            "webpack://x/./node_modules/@sc/pkg/index.js",
            "webpack://x/./node_modules/.pnpm/next@15.2.2_react@19.0.0/node_modules/next/dist/a.js",
            "webpack://x/./node_modules/lodash/package.json", "webpack://x/./node_modules/bad\tname/x.js"],
            "sourcesContent": ["1", "2", '{"version":"4.17.20"}', "3"]}))
        repo = self.put("repo.json", json.dumps({"somelib": {"extractors": {"filecontent": [r"/\*! somelib v(§§version§§) \*/"]}}}))
        with mock.patch.object(self.m, "ROOT", str(root)), mock.patch.object(self.m, "DATA", str(self.tmp / "data")):
            code, out = run(self.m, "e1", "--from-dir", str(self.tmp / "in"), "--no-jsluice", "--retire-repo", str(repo))
        self.assertEqual(code, 0, out)
        rows = {tuple(ln.split("\t")[:3]) for ln in (root / "engagements/e1/work/stack.tsv").read_text().splitlines() if not ln.startswith("#")}
        self.assertEqual(rows, {("manual", "1.0", "cpe:2.3:a:v:manual"), ("somelib", "1.2.3", "npm"), ("@sc/pkg", "", "npm"),
                                ("next", "15.2.2", "npm"), ("lodash", "4.17.20", "npm")}, out)

    def test_sourcemap_header(self):
        done = subprocess.CompletedProcess([], 0, b"body\n/m/x.map\n\n200", b"")
        with mock.patch.object(self.m.subprocess, "run", return_value=done):
            self.assertEqual(self.m.fetch("https://a.test/x.js"), b"body")
        hdr = self.m.HEADER_MAPS["https://a.test/x.js"]
        self.assertEqual(self.m.map_url_for("https://a.test/x.js", b"var a;", hdr), ("url", "https://a.test/m/x.map"))
        self.assertIsNone(self.m.map_url_for("https://a.test/x.js", b"var a;", "https://other.test/x.map")[0])


class Depconf(Tmp):
    def test_unclaimed(self):
        m = load("depconf-check")
        self.put("p/package.json", json.dumps({"dependencies": {"left": "^1", "@corp/ui": "1", "local": "file:../x", "al": "npm:real@1"}}))
        self.put("p/requirements.txt", "Flask_Thing==1.0  # c\n-r other.txt\n")
        self.put("p/a.js.map", json.dumps({"sources": ["../node_modules/internal-thing/x.js"]}))
        seen = []

        def status(url):
            seen.append(url)
            return 404 if ("internal-thing" in url or "corp" in url) else 503 if "real" in url else 200
        with mock.patch.object(m, "status", status):
            code, out = run(m, str(self.tmp / "p"), "--delay", "0")
        self.assertEqual(code, 0, out)
        self.assertEqual(sorted(seen), sorted([
            "https://pypi.org/pypi/flask-thing/json", "https://registry.npmjs.org/@corp%2Fui", "https://registry.npmjs.org/internal-thing",
            "https://registry.npmjs.org/left", "https://registry.npmjs.org/real"]))
        self.assertRegex(out, r"internal-thing \| unclaimed")
        self.assertRegex(out, r"real \| unknown \(HTTP 503\)")
        self.assertNotRegex(out, r"\| left \|")


class Takeover(Tmp):
    def test_triage(self):
        m = load("takeover-check")
        ct = self.put("ct.json", json.dumps([{"name_value": "a.example.com\n*.example.com\nb.example.com"},
                                             {"name_value": "c.example.com\nx.other.test\nd.example.com\ne.example.com"}]))
        dns = self.put("dns.tsv", "a.example.com\tgone.elasticbeanstalk.com\tNXDOMAIN\nb.example.com\tx.s3.amazonaws.com\tNOERROR\n"
                       "c.example.com\tfine.cdn.test\tNOERROR\nx.other.test\tq.bitbucket.io\tNXDOMAIN\n")
        doh = self.put("doh.jsonl", json.dumps({"Status": 3, "Question": [{"name": "d.example.com.", "type": 5}],
                                                "Answer": [{"name": "d.example.com.", "type": 5, "data": "nothing.vendor.test."}]}) + "\n")
        code, out = run(m, "--ct", str(ct), "--dns", str(dns), "--dns", str(doh), "--scope", "*.example.com")
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"a\.example\.com \| candidate \| AWS/Elastic Beanstalk")
        self.assertRegex(out, r"b\.example\.com \| check \| AWS/S3")
        self.assertRegex(out, r"d\.example\.com \| dangling")
        self.assertNotIn("c.example.com |", out)
        self.assertNotIn("other.test", out)
        self.assertIn("e.example.com", out.split("No DNS data")[1])
        self.assertIn("can-i-take-over-xyz", out)
        self.assertIn("CC BY 4.0", out)


PROFILE = {"identities": {"A": {"headers": {"Authorization": "Bearer aaaa-token"}, "markers": ["MARK-A"]},
                          "B": {"headers": {"Authorization": "Bearer bbbb-token"}}}}


class Authz(Tmp):
    def setUp(self):
        super().setUp()
        self.m = load("authz-diff")
        shutil.copytree(ROOT / "tools/enforcer", self.tmp / "tools/enforcer")
        self.put("engagements/e1/scope.yaml", "in_scope:\n  - app.example.com\nrules:\n  rate_limit_rps: 1000\n")
        self.put("active/e1", "")
        self.put("engagements/e1/work/authz-profiles.json", json.dumps(PROFILE))
        self.fd = self.tmp / "engagements/e1/findings/f1"
        self.sent = []
        self.a_status = 200
        for p in (mock.patch.object(self.m, "ROOT", self.tmp), mock.patch.object(self.m, "send", self.send)):
            p.start()
            self.addCleanup(p.stop)

    def send(self, method, url, headers, body=None, timeout=30):
        self.sent.append((method, url, dict(headers)))
        s = self.a_status if "aaaa" in dict(headers).get("Authorization", "") else self.x_status
        return {"status": s, "headers": {}, "body": '{"id": 42, "owner": "MARK-A"}' if s == 200 else "{}", "error": None}

    x_status = 200

    def pin(self, method="GET", path="/api/users/42"):
        from_tools = self.m.evidence_mod()
        req = self.put("req.txt", f"{method} {path} HTTP/1.1\nHost: app.example.com\nAuthorization: Bearer old\nX-App: 1\n\n")
        res = self.put("res.txt", "HTTP/1.1 200 OK\n\n{}\n")
        self.fd.mkdir(parents=True)
        for role in ("baseline", "proof"):
            from_tools.pin(str(self.fd), role, str(req), str(res))

    def roles(self):
        return [r["role"] for r in json.loads((self.fd / "evidence/manifest.json").read_text())["rows"]]

    def test_recheck_confirms(self):
        self.pin()
        code, out = run(self.m, "e1", "--recheck", str(self.fd))
        self.assertEqual(code, 0, out)
        self.assertEqual([h["Authorization"].split()[1][:1] for _, _, h in self.sent], ["a", "b", "a"])
        self.assertEqual({h["X-App"] for _, _, h in self.sent}, {"1"})
        self.assertEqual(self.roles(), ["baseline", "proof", "verification"])
        stored = "".join(p.read_text() for p in (self.fd / "evidence/raw").iterdir())
        self.assertNotIn("bbbb-token", stored)

    def test_recheck_dry_run_sends_nothing(self):
        self.pin()
        self.assertEqual(run(self.m, "e1", "--recheck", str(self.fd), "--dry-run")[0], 0)
        self.assertEqual(self.sent, [])

    def test_recheck_silent_when_fixed(self):
        self.pin()
        self.x_status = 403
        code, out = run(self.m, "e1", "--recheck", str(self.fd))
        self.assertEqual(code, 1, out)
        self.assertEqual(self.roles(), ["baseline", "proof"])

    def test_recheck_stale_session(self):
        self.pin()
        self.a_status = 401
        code, out = run(self.m, "e1", "--recheck", str(self.fd))
        self.assertEqual(code, 1, out)
        self.assertIn("stale session", out)

    def test_recheck_refuses_writes(self):
        self.pin(method="POST")
        code, out = run(self.m, "e1", "--recheck", str(self.fd))
        self.assertIn("GET/HEAD", out)
        self.assertEqual(self.sent, [])

    def test_recheck_refuses_out_of_scope(self):
        self.pin(path="https://evil.test/x")
        run(self.m, "e1", "--recheck", str(self.fd))
        self.assertEqual(self.sent, [])

    def test_baseline_401_reason(self):
        r = self.m.classify("https://t.test/api/u/1", {"status": 401, "headers": {}, "body": "", "error": None},
                            {"status": 200, "headers": {}, "body": "x", "error": None}, "B", False, [], [])
        self.assertEqual(r["verdict"], "INCONCLUSIVE")
        self.assertIn("stale session", r["reason"])

    def test_identical_except_credentials(self):
        same = [("Accept", "*/*"), ("Authorization", "a"), ("X-Api-Key", "1")]
        self.assertEqual(self.m.request_mismatch(same, [("Accept", "*/*"), ("Cookie", "c")], False), [])
        self.assertEqual(self.m.request_mismatch(same, same + [("X-Tenant", "b")], False), ["x-tenant"])
        self.assertEqual(self.m.request_mismatch(same, [("Authorization", "b")], False), ["accept"])
        self.assertEqual(self.m.request_mismatch(same, [], True), [])

    def test_report_limitations_and_mismatch_downgrade(self):
        prof = json.loads(json.dumps(PROFILE))
        prof["identities"]["B"]["headers"]["X-Tenant"] = "other"
        self.put("engagements/e1/work/authz-profiles.json", json.dumps(prof))
        day = "2026-01-02"
        self.put(f"log/proxy-{day}.jsonl", json.dumps({"ev": "response", "engagement": "e1", "status": 200, "method": "GET",
                                                       "url": "https://app.example.com/api/users/42"}) + "\n")
        with mock.patch.object(self.m, "LOGDIR", self.tmp / "log"):
            code, out = run(self.m, "e1", "--from", day)
        rep = next((self.tmp / "engagements/e1/work").glob("authz-diff-*.md")).read_text()
        self.assertIn("| limitations |", rep)
        self.assertIn("x-tenant", rep)
        self.assertIn("| INCONCLUSIVE |", rep)
        self.assertNotIn("| LIKELY_BOLA |", rep)


if __name__ == "__main__":
    unittest.main()
