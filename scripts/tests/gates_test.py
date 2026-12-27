#!/usr/bin/env python3
"""Acceptance gate tests: redaction, finding gate, dupcheck header, coverage check. Offline, stdlib only."""
import base64
import contextlib
import datetime as dt
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.dont_write_bytecode = True
from dash_lib import data, evidence, gate  # noqa: E402

TODAY = dt.date.today().isoformat()


def tool(root, name, *args, env=None):
    p = subprocess.run([sys.executable, "-B", str(root / "tools" / name), *args], capture_output=True, text=True,
                       env=dict(os.environ, **(env or {})))
    return p.returncode, p.stdout + p.stderr


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


class Redaction(unittest.TestCase):
    def gone(self, text, secret="s3cretVAL12345"):
        out, n = evidence.redact(text)
        self.assertNotIn(secret, out, out)
        self.assertGreater(n, 0)
        return out

    def test_curl_verbose_and_indented_headers(self):
        for line in ("> Cookie: sid=s3cretVAL12345", "> Authorization: Custom s3cretVAL12345",
                     "< Set-Cookie: a=s3cretVAL12345; Path=/", "    Cookie: sid=s3cretVAL12345",
                     "* Authorization: s3cretVAL12345", "Session-Id: s3cretVAL12345", "> X-Auth-Key: s3cretVAL12345"):
            self.gone(line + "\r\nAccept: */*")

    def test_har_and_nested_json(self):
        self.gone(json.dumps({"log": {"entries": [{"request": {"headers": [{"name": "Cookie", "value": "sid=s3cretVAL12345"}]}}]}}))
        self.gone(json.dumps({"headers": [{"value": "s3cretVAL12345", "name": "Authorization"}]}))
        self.gone(json.dumps({"cookies": [{"name": "sid", "value": "s3cretVAL12345"}]}))
        self.gone(json.dumps({"body": json.dumps({"password": "s3cretVAL12345"})}))
        self.gone(json.dumps({"body": json.dumps({"inner": json.dumps({"auth": "s3cretVAL12345"})})}))
        for key in ("tokens", "auth", "key"):
            val = ["s3cretVAL12345"] if key == "tokens" else "s3cretVAL12345"
            self.gone(json.dumps({key: val}))
            self.gone("HTTP/1.1 200 OK\nContent-Type: application/json\n\n" + json.dumps({key: val}))
            self.gone("truncated {" + json.dumps({key: val})[1:-1] + ", ")

    def test_url_form_xml_multipart_and_key_ids(self):
        self.gone("GET /cb?state=1&code=s3cretVAL12345 HTTP/1.1")
        self.gone("Location: https://app.example.com/reset/s3cretVAL12345")
        self.gone("SAMLResponse=s3cretVAL12345&RelayState=/")
        self.gone("<user><password>s3cretVAL12345</password></user>")
        self.gone('--b\r\nContent-Disposition: form-data; name="password"\r\n\r\ns3cretVAL12345\r\n--b--')
        self.gone("id=AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP")

    def test_command_line_and_url_credentials(self):
        v = "s3cretVAL12345"
        for text in (f"curl -H 'Cookie: sid={v}' https://a.test/", f'curl --header "X-Session-Token: {v}" https://a.test/',
                     f"curl -b 'sid={v}' https://a.test/", f"curl -sb sid={v} https://a.test/",
                     f"curl -u admin:{v} https://a.test/", f"curl --user 'admin:{v}' https://a.test/",
                     f"curl https://admin:{v}@a.test/x"):
            with self.subTest(text=text):
                self.assertIn("a.test", self.gone(text))

    def test_markup_param_and_encoded_shapes(self):
        v = "s3cretVAL12345"
        for text in (f'<input type="hidden" name="csrf_token" value="{v}">', f"<input value='{v}' name='password'>",
                     f'<meta name="csrf-token" content="{v}">', f"<ns:Password>{v}</ns:Password>",
                     f"GET /x?sig={v} HTTP/1.1", f"GET /cb?state={v} HTTP/1.1", '{"pin":%s}' % 48151623,
                     f'{{"passcode":"{v}"}}', f"{{'token': '{v}'}}", f"d=%7B%22token%22%3A%22{v}%22%7D",
                     f"d=%7b%22password%22%3a+%22{v}%22%7d", f"Sec-WebSocket-Protocol: bearer, {v}"):
            with self.subTest(text=text):
                self.gone(text, "48151623" if "48151623" in text else v)

    def test_new_shapes_keep_evidence(self):
        keep = ('GET /go?u=https://a.test@evil.test HTTP/1.1\nSec-WebSocket-Protocol: bearer\n\n'
                '<input name="q" value="x"><meta name="viewport" content="width=1">\n'
                "curl -b cookies.txt -u admin https://a.test/; git checkout -b topic")
        self.assertEqual(evidence.redact(keep), (keep, 0))

    def test_large_text_stays_fast(self):
        chunks = ('a="token', "<input name=", "'Cookie:", "https://", "x" * 50 + "token", "%22token%22%3A", "-u ", "<a:")
        for chunk in chunks:
            text = chunk * (300_000 // len(chunk))
            start = time.monotonic()
            evidence.redact(text)
            self.assertLess(time.monotonic() - start, 5, chunk)

    def test_known_secret_in_base64_refuses_pin(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            put(root / "secrets" / "acme-accounts.env", "A_PASSWORD=hunter2hunter2?>\n")
            fdir = root / "engagements" / "acme" / "findings" / "a-1"
            fdir.mkdir(parents=True)
            resp = put(root / "resp.txt", "HTTP/1.1 200 OK\n\nok\n")
            for prefix in (b"", b"u", b"u:"):
                blob = base64.urlsafe_b64encode(prefix + b"hunter2hunter2?>&x=1").decode()
                req = put(root / "req.txt", f"GET /x?d={blob} HTTP/1.1\n\n")
                with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                    evidence.pin(str(fdir), "proof", str(req), str(resp))

    def test_evidence_that_matters_stays(self):
        keep = ('HTTP/1.1 302 Found\nLocation: https://evil.test/x\nWWW-Authenticate: Bearer realm="a"\n\n'
                '{"error":{"code":"forbidden"},"author":"viewer","session":{"role":"viewer"}}')
        self.assertEqual(evidence.redact(keep)[0], keep)

    def test_known_engagement_secret_refuses_pin(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            put(root / "secrets" / "acme-accounts.env", "A_PASSWORD=hunter2hunter2\n")
            fdir = root / "engagements" / "acme" / "findings" / "a-1"
            fdir.mkdir(parents=True)
            req = put(root / "req.txt", "GET /x HTTP/1.1\n\n")
            resp = put(root / "resp.txt", "HTTP/1.1 200 OK\n\nyour pass is hunter2hunter2\n")
            with self.assertRaises(ValueError) as cm:
                evidence.pin(str(fdir), "proof", str(req), str(resp))
            self.assertNotIn("hunter2hunter2", str(cm.exception))
            self.assertFalse((fdir / "evidence").exists() and any((fdir / "evidence" / "raw").iterdir()))


class Base(unittest.TestCase):
    """A scratch checkout with one finding that passes the gate; each test breaks one thing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        shutil.copytree(ROOT / "tools", self.root / "tools", ignore=shutil.ignore_patterns("__pycache__"))
        self.f = self.root / "engagements" / "acme" / "findings" / "a-1"
        self.f.mkdir(parents=True)
        self.yaml = dict(id="a-1", program="Acme", platform="example", title="t", severity="Medium",
                         cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", status="ready", report_state="none",
                         report_ref="", l_level="L4", verification="verified", counterevidence="",
                         dupcheck_date=TODAY, repro_date=TODAY, blocker="none", note="")
        self.gate = dict({"class": "access-control"}, impact_demonstrated="viewer reads the secret", victim="tenant",
                         evidence_row="2", bydesign_quote="Viewers cannot read secrets",
                         bydesign_url="https://a.test/docs", exclusion_quote="none listed",
                         objection="admins can see it anyway", objection_answer="a viewer is not an admin")
        self.dup = {"date": TODAY, "queries": "settings secret", "pressure": "COLD", "hits": "0"}
        self.reqs = {
            "baseline": "GET /api/p/42/secrets HTTP/1.1\nHost: a.test\nAuthorization: x\n\n",
            "proof": "GET /api/p/42/settings HTTP/1.1\nHost: a.test\nAuthorization: x\n\n",
            "control": "GET /api/p/42/settings HTTP/1.1\nHost: a.test\n\n"}
        self.resps = {
            "baseline": "HTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{}\n",
            "proof": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"name\":\"MARK-1\"}\n",
            "control": "HTTP/1.1 401 Unauthorized\nContent-Type: application/json\n\n{}\n"}
        self.identity, self.marker = {}, None
        put(self.f / "poc-run-fresh.txt", "BASELINE 403\nBYPASS 200\nCONTROL 401\nPASS\n")

    def tearDown(self):
        self.tmp.cleanup()

    def lint(self, *flags):
        put(self.f / "finding.yaml", "".join(f"{k}: {json.dumps(v)}\n" for k, v in self.yaml.items()))
        (self.f / "gate.yaml").unlink(missing_ok=True)
        if self.gate is not None:
            put(self.f / "gate.yaml", "".join(f"{k}: {json.dumps(v)}\n" for k, v in self.gate.items()))
        if self.dup is not None:
            put(self.f / "dupcheck.txt", "# dupcheck x\n" + "".join(f"{k}: {v}\n" for k, v in self.dup.items()) + "\n## items\n")
        shutil.rmtree(self.f / "evidence", ignore_errors=True)
        for role in self.reqs:
            evidence.pin(str(self.f), role, str(put(self.root / "q.txt", self.reqs[role])),
                         str(put(self.root / "r.txt", self.resps[role])), identity=self.identity.get(role),
                         marker=self.marker)
        return tool(self.root, "finding-lint", *flags, str(self.f))


class Gate(Base):
    def passes(self, *flags):
        rc, out = self.lint(*flags)
        self.assertEqual(rc, 0, out)
        return out

    def fails(self, needle, *flags):
        rc, out = self.lint(*flags)
        self.assertEqual(rc, 1, out)
        self.assertIn(needle, out)

    def test_complete_finding_passes(self):
        self.passes()
        self.yaml["status"] = "repro_ok"
        self.passes("--gate")

    def test_i14_not_ready(self):
        for key, value, needle in (("verification", "false_positive", "verification"), ("repro_date", "", "repro_date"),
                                   ("dupcheck_date", "2020-19-39", "dupcheck_date"),
                                   ("dupcheck_date", "2020-01-02", "dupcheck_date"), ("l_level", "L3", "L4")):
            old, self.yaml[key] = self.yaml[key], value
            self.fails(needle)
            self.yaml[key] = old

    def test_roles_required(self):
        del self.reqs["baseline"]
        self.fails("baseline")

    def test_ready_needs_gate_record_and_fields(self):
        for key in ("impact_demonstrated", "victim", "evidence_row", "objection", "objection_answer",
                    "exclusion_quote", "bydesign_quote", "class"):
            old = self.gate.pop(key)
            self.fails(key)
            self.gate[key] = old
        self.gate["evidence_row"] = "9"
        self.fails("evidence_row")
        self.gate["evidence_row"] = "2"
        del self.gate["bydesign_quote"], self.gate["bydesign_url"]
        self.gate["sibling_control_row"] = "1"
        self.passes()
        self.gate = None
        self.fails("gate.yaml")

    def test_gate_flag_on_repro_ok(self):
        self.yaml["status"], self.gate = "repro_ok", None
        self.passes()
        self.fails("gate.yaml", "--gate")

    def test_low_severity_needs_override(self):
        self.yaml.update(severity="Low", cvss="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N")
        self.fails("override_reason")
        self.gate["override_reason"] = "program pays low"
        self.passes()

    def test_cvss(self):
        for vector, score in (("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
                              ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
                              ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)):
            self.assertEqual(gate.cvss31("CVSS:3.1/" + vector), score, vector)
        self.assertIsNone(gate.cvss31("CVSS:3.1/AV:N"))
        self.yaml["severity"] = "Critical"
        self.fails("6.5")

    def test_dupcheck_record(self):
        for key, value, needle in (("date", "2020-01-02", "dupcheck.txt"), ("queries", "", "queries"),
                                   ("hits", "2", "dup_review"), ("pressure", "UNKNOWN", "disclosed_checked")):
            old, self.dup[key] = self.dup[key], value
            self.fails(needle)
            self.dup[key] = old
        self.dup.update(hits="2", pressure="UNKNOWN")
        self.gate.update(dup_review="different endpoint", disclosed_checked="https://a.test/hacktivity none")
        self.passes()
        self.dup = None
        (self.f / "dupcheck.txt").unlink()
        self.fails("dupcheck.txt")

    def test_fresh_run(self):
        put(self.f / "poc-run-fresh.txt", "BASELINE\nPASS\n")
        self.fails("poc-run-fresh.txt")
        put(self.f / "poc-run-fresh.txt", "BASELINE BYPASS CONTROL PASS\n")
        os.utime(self.f / "poc-run-fresh.txt", (1, 1))
        put(self.f / "poc.py", "print()\n")
        self.fails("older than poc.py")

    def test_rows_need_request_and_status_line(self):
        for store, role in ((self.reqs, "baseline"), (self.resps, "control"), (self.resps, "proof")):
            old, store[role] = store[role], "\n\n"
            self.fails("line not readable")
            store[role] = old
        self.reqs["proof"] = ("*   Trying 127.0.0.1:443...\n> GET /api/p/42/settings HTTP/2\n> Host: a.test\n"
                              "> Authorization: x\n>\n")
        self.resps["proof"] = "< HTTP/2 200\n< content-type: application/json\n<\nMARK\n"
        self.reqs["baseline"] = (":method: GET\n:authority: a.test\n:path: /api/p/42/secrets\n"
                                 "authorization: x\n\n")
        self.resps["baseline"] = ":status: 403\ncontent-type: application/json\n\n{}\n"
        self.passes()

    def test_run_verdict(self):
        head = "BASELINE 403\nBYPASS 200\nCONTROL 401\n"
        for text, needle in ((head + "FAIL (expected PASS)\n", "FAIL"),
                             ("BASELINE 403\nBYPASS not reproduced\nCONTROL 401\nFAIL (expected PASS)\n", "FAIL"),
                             (head + "PASS\nRESULT: FAIL\n", "FAIL"), (head + "CONTROL 200 FAIL\nPASS\n", "FAIL"),
                             (head + "we expected PASS\n", "no PASS"),
                             ("the BASELINE and BYPASS and CONTROL\nPASS\n", "lacks BASELINE")):
            put(self.f / "poc-run-fresh.txt", text)
            with self.subTest(text=text):
                self.fails(needle)
        put(self.f / "poc-run-fresh.txt", "[+] BASELINE: 403\n[+] BYPASS: 200\n[+] CONTROL: 401\nVERDICT: PASS\n")
        self.passes()

    def test_severity_enum_and_vector(self):
        vector = self.yaml["cvss"]
        for bad in ("", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"):
            self.yaml["cvss"] = bad
            self.fails("CVSS 3.1 vector")
        self.yaml.update(cvss=vector, severity="Urgent")
        self.fails("Urgent")
        self.yaml["severity"] = "P2"
        self.passes()

    def test_class_spellings_and_unknown(self):
        self.resps["proof"] = "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{}\n"
        for name in ("xss-stored", "XSS (stored)", "Stored XSS", "reflected_xss", "Cross-Site Scripting"):
            self.gate["class"] = name
            with self.subTest(name=name):
                self.fails("media type")
        self.gate["class"] = "Unvalidated Redirect"
        self.fails("off-site")
        for name in ("n/a", "other"):
            self.gate["class"] = name
            self.assertIn("no class rule", self.passes())

    def test_control_must_differ(self):
        self.resps["control"] = self.resps["proof"]
        self.fails("identical to the proof response")
        self.resps["control"] = "HTTP/1.1 401 Unauthorized\n\n"
        self.reqs["control"] = self.reqs["proof"]
        self.fails("identical to the proof request")
        self.identity = {"proof": "viewer", "control": "revoked"}
        self.passes()

    def test_marker(self):
        self.marker = "MARK-1"
        self.passes()
        self.marker = "MARK-2"
        self.fails("marker")
        self.marker = "MARK-1"
        self.resps["control"] = "HTTP/1.1 401 Unauthorized\n\nMARK-1\n"
        self.fails("marker")

    def test_access_control_needs_two_identities(self):
        self.reqs["control"] = "GET /api/other HTTP/1.1\nHost: a.test\n\n"
        self.fails("two identities")
        self.reqs["control"] = "GET /api/p/7/settings HTTP/1.1\nHost: a.test\nAuthorization: y\n\n"
        out = self.passes()
        self.assertIn("identit", out)  # unlabelled credentials: a doubt, not a refusal
        self.identity = {"proof": "A", "control": "A"}
        self.fails("two identities")

    def test_xss_media_type(self):
        self.gate["class"] = "xss"
        self.fails("media type")
        self.resps["proof"] = "HTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8\n\n<b>x</b>\n"
        self.passes()
        self.resps["proof"] = "HTTP/1.1 200 OK\n\n<b>x</b>\n"
        self.passes()

    def test_open_redirect_location(self):
        self.gate["class"] = "open-redirect"
        for loc in ("/home", "https://a.test/home"):
            self.resps["proof"] = f"HTTP/1.1 302 Found\nLocation: {loc}\n\n"
            self.fails("off-site")
        for loc in ("https://evil.test/x", "//evil.test/x", "/\\evil.test"):
            self.resps["proof"] = f"HTTP/1.1 302 Found\nLocation: {loc}\n\n"
            with self.subTest(loc=loc):
                self.passes()
        self.resps["proof"] = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<script src=a.js></script>\n"
        self.passes()

    def test_ssrf_is_never_refused_by_class(self):
        self.gate["class"] = "ssrf"
        self.reqs["control"] = "GET /api/other HTTP/1.1\nHost: a.test\n\n"
        self.passes()

    def test_closed_needs_counterevidence(self):
        self.yaml.update(status="duplicate", report_state="duplicate", report_ref="1")
        self.fails("counterevidence")
        self.yaml["counterevidence"] = "same root cause reported first"
        self.passes()


class Dupcheck(unittest.TestCase):
    def run_it(self, out_dir, items, extra=()):
        ld = importlib.machinery.SourceFileLoader("dupcheck_t", str(ROOT / "tools" / "dupcheck"))
        m = importlib.util.module_from_spec(importlib.util.spec_from_loader("dupcheck_t", ld))
        ld.exec_module(m)
        m.pressure = lambda plat, handle: {"per_day": None, "source": "stub", "note": "stub"}
        m.h1_items = lambda handle, pages=8: items
        m.advisories = lambda v, w: []
        m.writeups = lambda v, w: []
        old, sys.argv = sys.argv, ["dupcheck", "h1:acme", "settings secret", "--out", str(out_dir), *extra]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                m.main()
        finally:
            sys.argv = old

    def test_out_writes_parseable_header_and_keeps_notes(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "dupcheck.txt"
            f.write_text("changelog: nothing\n")
            item = {"id": 1, "title": "settings secret leak", "summary": "", "url": "u", "submitted": None,
                    "disclosed": True, "sev": "", "cwe": ""}
            self.run_it(t, [item])
            head = gate.dup_header(f.read_text())
            self.assertEqual((head["date"], head["queries"], head["pressure"], head["hits"]),
                             (dt.datetime.now(dt.timezone.utc).date().isoformat(), "settings secret", "UNKNOWN", "1"))
            self.assertIn("changelog: nothing", f.read_text())
            self.run_it(t, [])
            self.assertEqual(f.read_text().count("changelog: nothing"), 1)
            self.assertEqual(gate.dup_header(f.read_text())["hits"], "0")


class Coverage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        shutil.copytree(ROOT / "tools", self.root / "tools", ignore=shutil.ignore_patterns("__pycache__"))
        self.e = self.root / "engagements" / "acme"
        put(self.e / "work" / "surface.md", "## orders [cj:idor,authz]\n## login [cj:auth]\n")
        put(self.e / "work" / "test-log.md", "one\ntwo\n")
        put(self.root / "log" / "proxy-2026-01-01.jsonl",
            json.dumps({"ts": "2026-01-01T10:00:00+0000", "engagement": "acme"}) + "\n")
        self.ok = [("orders", "idor", "no_issue_found", "work/test-log.md:2"),
                   ("orders", "authz", "waived:single role product", ""),
                   ("login", "auth", "ruled_out", "2026-01-01T10:00:00+0000")]

    def tearDown(self):
        self.tmp.cleanup()

    def run_it(self, rows, *args):
        put(self.e / "work" / "coverage.tsv", "".join("\t".join((*r, "2026-01-02")) + "\n" for r in rows))
        return tool(self.root, "coverage-gaps", *args, env={"LEASHED_PROXYLOG": str(self.root / "log")})

    def test_junk_rows_do_not_cover_a_surface(self):
        put(self.e / "work" / "surface.md", "## Invoices API [cj:idor]\n## Team settings [cj:xss]\n")
        junk = [("i", "idor", "ruled_out", "https://x"), ("i", "xss", "ruled_out", "https://x")]
        rc, out = self.run_it(junk, "acme", "--check")
        self.assertEqual(rc, 1, out)
        for needle in ("Invoices API x idor", "Team settings x xss", "with no row: 2"):
            self.assertIn(needle, out)

    def test_complete_ledger_passes(self):
        for args in (("acme", "--check"), ("--all", "--check"), ("--all",)):
            rc, out = self.run_it(self.ok, *args)
            self.assertEqual(rc, 0, out)

    def test_gaps_fail(self):
        for bad, needle in (
                (("orders", "idor", "no_issue_found", "work/test-log.md:9"), "test-log.md:9"),
                (("orders", "idor", "no_issue_found", "work/none.md"), "none.md"),
                (("orders", "idor", "no_issue_found", "looked fine"), "looked fine"),
                (("orders", "idor", "no_issue_found", "2026-02-02T00:00:00Z"), "2026-02-02"),
                (("orders", "idor", "needs_follow_up", ""), "needs_follow_up"),
                (("orders", "idor", "waived:", ""), "waived")):
            for args in (("acme", "--check"), ("--all", "--check")):
                rc, out = self.run_it([bad] + self.ok[1:], *args)
                self.assertEqual(rc, 1, out)
                if args[0] == "acme":
                    self.assertIn(needle, out)

    def test_open_cell_and_missing_classes(self):
        rc, out = self.run_it(self.ok[:1] + self.ok[2:], "acme", "--check")
        self.assertEqual(rc, 1, out)
        self.assertIn("orders x authz", out)
        put(self.e / "work" / "surface.md", "## orders\n")
        rc, out = self.run_it(self.ok, "acme", "--check")
        self.assertEqual(rc, 1, out)
        self.assertIn("no declared class", out)

    def test_missing_ledger(self):
        (self.e / "findings" / "a-1").mkdir(parents=True)
        for args in (("acme", "--check"), ("--all",)):
            rc, out = tool(self.root, "coverage-gaps", *args)
            self.assertEqual(rc, 1, out)

    def test_siblings(self):
        put(self.e / "work" / "access-gaps.json", json.dumps({"matrix": [
            {"host": "a.test", "method": "GET", "route": "/api/orders/{id}"},
            {"host": "a.test", "method": "GET", "route": "/api/orders/{id}/export"},
            {"host": "a.test", "method": "GET", "route": "/api/users/{id}"}]}))
        rc, out = self.run_it(self.ok + [("GET /api/users/{id}", "idor", "reported", "x")],
                              "acme", "--siblings", "idor", "/api/orders/{id}")
        self.assertEqual(rc, 0, out)
        self.assertIn("/api/orders/{id}/export", out)
        self.assertNotIn("/api/users", out)

    def test_dashboard_knows_waived(self):
        put(self.e / "work" / "coverage.tsv", "s\tc\twaived:reason\t\t2026-01-02\n")
        old, data.ENG = data.ENG, str(self.root / "engagements")
        try:
            self.assertFalse(data.coverage()[0]["rows"][0]["bad"])
        finally:
            data.ENG = old


if __name__ == "__main__":
    unittest.main()
