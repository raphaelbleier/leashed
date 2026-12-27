#!/usr/bin/env python3
"""oob receiver and client, against a local `wrangler dev` (no account, no network).

Needs: npm ci in oob-worker/. Run from anywhere: python3 scripts/tests/oob_test.py
"""
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORKER = os.path.join(REPO, "oob-worker")
CLIENT = os.path.join(REPO, "tools", "oob")
SECRET = "test-only-secret-0123456789abcdef0123456789"

GOOD = {"enabled": True, "quote": "Out-of-band testing with your own server is allowed.",
        "source_url": "https://example.com/policy", "hosts": ["app.a.test"]}


class Dev:
    def __init__(self, **variables):
        self.tmp = tempfile.TemporaryDirectory()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        wrangler = os.path.join(WORKER, "node_modules", ".bin", "wrangler")
        if not os.path.exists(wrangler):
            raise RuntimeError("wrangler missing: run npm ci in oob-worker/")
        cmd = [wrangler, "dev", "--ip", "127.0.0.1", "--port", str(self.port), "--inspector-port", "0",
               "--persist-to", os.path.join(self.tmp.name, "state"), "--show-interactive-dev-session", "false"]
        for key, value in {"OOB_SECRET": SECRET, **variables}.items():
            cmd += ["--var", f"{key}:{value}"]
        # An empty config home keeps any real Cloudflare login out of the run.
        env = {**os.environ, "XDG_CONFIG_HOME": self.tmp.name, "WRANGLER_SEND_METRICS": "false", "CI": "true"}
        self.log_path = os.path.join(self.tmp.name, "dev.log")
        with open(self.log_path, "w") as log:
            self.proc = subprocess.Popen(cmd, cwd=WORKER, env=env, stdout=log, stderr=subprocess.STDOUT,
                                         start_new_session=True)
        deadline = time.time() + 60
        while time.time() < deadline and self.proc.poll() is None:
            try:
                self.request("GET", "/")
                return
            except OSError:
                time.sleep(0.3)
        log = self.log()
        self.stop()
        raise RuntimeError("wrangler dev did not start:\n" + log[-3000:])

    def log(self):
        with open(self.log_path) as f:
            return f.read()

    def stop(self):
        if self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGTERM)
            self.proc.wait(20)
        self.tmp.cleanup()

    def request(self, method, path, body=None, headers=None, auth=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        headers = dict(headers or {})
        if auth:
            headers["Authorization"] = f"Bearer {auth}"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data

    def api(self, method, path, payload=None, auth=SECRET):
        status, _, data = self.request(method, path, body=None if payload is None else json.dumps(payload), auth=auth)
        return status, (json.loads(data) if data.startswith((b"{", b"[")) else data)

    def token(self, **extra):
        status, row = self.api("POST", "/api/tokens", {"engagement": "example-co", "finding": "ex-001", **extra})
        assert status == 201, (status, row)
        return row

    def answer(self, path, method="GET"):
        status, headers, data = self.request(method, path)
        headers.pop("date", None)
        return status, headers, data


class Receiver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev = Dev()

    @classmethod
    def tearDownClass(cls):
        cls.dev.stop()

    def test_01_hit_is_stored_redacted_and_cut(self):
        row = self.dev.token()
        self.assertRegex(row["token"], r"^[0-9a-f]{32}$")
        status, _, data = self.dev.request(
            "POST", f"/{row['token']}/x?q=1", body="A" * 10000,
            headers={"Cookie": "sid=topsecret", "Authorization": "Bearer topsecret", "X-Probe": "yes"})
        self.assertEqual((status, data.decode().strip()), (200, row["marker"]))
        [hit] = self.dev.api("GET", f"/api/tokens/{row['token']}/hits")[1]
        headers = dict(hit["headers"])
        self.assertEqual((hit["method"], hit["path"]), ("POST", f"/{row['token']}/x?q=1"))
        self.assertEqual((headers["cookie"], headers["authorization"], headers["x-probe"]),
                         ("[REDACTED]", "[REDACTED]", "yes"))
        self.assertNotIn("topsecret", json.dumps(hit))
        self.assertEqual((len(hit["body"]), hit["truncated"], hit["ip"]), (4096, True, "127.0.0.1"))
        self.assertTrue(hit["time"].endswith("Z"))

    def test_02_dead_tokens_look_like_unknown_paths(self):
        expired, revoked = self.dev.token(ttl=1), self.dev.token()
        self.assertEqual(self.dev.api("DELETE", f"/api/tokens/{revoked['token']}")[0], 200)
        time.sleep(1.5)
        for method in ("GET", "POST"):
            baseline = self.dev.answer("/nothing/here", method)
            self.assertEqual(baseline[0], 404)
            for token in ("0" * 32, expired["token"], revoked["token"]):
                self.assertEqual(self.dev.answer(f"/{token}", method), baseline)
        self.assertEqual(self.dev.api("GET", f"/api/tokens/{revoked['token']}/hits")[1], [])

    def test_03_reading_needs_the_secret(self):
        row = self.dev.token()
        baseline = self.dev.answer("/nothing/here")
        for auth in (None, "wrong", SECRET[:-1], SECRET + "x"):
            for path in ("/api/tokens", f"/api/tokens/{row['token']}/hits", "/api/nothing"):
                status, headers, data = self.dev.request("GET", path, auth=auth)
                headers.pop("date", None)
                self.assertEqual((status, headers, data), baseline)
        self.assertEqual(self.dev.api("POST", "/api/tokens", {"engagement": "e", "finding": "f"}, auth="no")[0], 404)

    def test_04_bad_requests_are_refused(self):
        for extra in ({"ttl": 518401}, {"ttl": 0}, {"finding": "a b"}, {"engagement": None},
                      {"redirect": {"statuses": [302] * 13}}, {"redirect": {"statuses": [200]}},
                      {"redirect": {"statuses": [302], "target": "http://other.test/", "hosts": ["app.a.test"]}},
                      {"redirect": {"statuses": [302], "target": "http://sub.app.a.test/", "hosts": ["app.a.test"]}},
                      {"redirect": {"statuses": [302], "target": "http://app.a.test/", "hosts": []}},
                      {"redirect": {"statuses": [302], "target": "file:///etc/hostname", "hosts": [""]}},
                      {"redirect": {"statuses": [302], "target": "http://u@app.a.test/", "hosts": ["app.a.test"]}}):
            status, _ = self.dev.api("POST", "/api/tokens", {"engagement": "e", "finding": "f", **extra})
            self.assertEqual(status, 400, extra)

    def test_05_redirect_chain(self):
        statuses = [302, *range(303, 314)]
        row = self.dev.token(redirect={"statuses": statuses, "hosts": ["app.a.test"],
                                       "target": "http://app.a.test/own-page"})
        path, seen = f"/{row['token']}", []
        for i in range(12):
            status, headers, _ = self.dev.request("GET", path + "?next=http://evil.test/")
            seen.append(status)
            location = headers["location"]
            if i < 11:
                self.assertTrue(location.endswith(f"/{row['token']}/_r/{i + 1}"), location)
                path = f"/{row['token']}/_r/{i + 1}"
        self.assertEqual((seen, location), (statuses, "http://app.a.test/own-page"))
        own = self.dev.token(redirect={"statuses": [302]})
        _, headers, _ = self.dev.request("GET", f"/{own['token']}")
        self.assertTrue(headers["location"].endswith(f"/{own['token']}/_final"))
        self.assertEqual(self.dev.request("GET", f"/{own['token']}/_final")[2].decode().strip(), own["marker"])

    def test_06_hits_per_minute_are_capped(self):
        row = self.dev.token()
        for _ in range(65):
            self.assertEqual(self.dev.request("GET", f"/{row['token']}")[0], 200)
        self.assertEqual(len(self.dev.api("GET", f"/api/tokens/{row['token']}/hits")[1]), 60)

    def client(self, scope, *args, active=True):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "engagements", "example-co"))
            os.makedirs(os.path.join(root, "active"))
            if active:
                os.mkdir(os.path.join(root, "active", "example-co"))
            with open(os.path.join(root, "engagements", "example-co", "scope.yaml"), "w") as f:
                json.dump(scope, f)  # JSON is YAML
            env = {**os.environ, "BB_ROOT": root, "OOB_SECRET": SECRET,
                   "OOB_URL": f"http://127.0.0.1:{self.dev.port}"}
            return subprocess.run([sys.executable, CLIENT, *args], env=env, capture_output=True, text=True,
                                  timeout=60)

    def test_07_client_refuses_without_valid_capability(self):
        new = ("new", "--engagement", "example-co", "--finding", "ex-refused")
        scope = {"in_scope": ["app.a.test"]}
        bad = [None, "yes", {**GOOD, "enabled": "true"}, {**GOOD, "enabled": False}, {**GOOD, "quote": "  short   "},
               {**GOOD, "source_url": "http://example.com/p"}, {**GOOD, "hosts": []},
               {**GOOD, "hosts": ["other.test"]}, {**GOOD, "hosts": ["*.a.test"]}]
        runs = [self.client({**scope, "capabilities": {"oob": cap}}, *new) for cap in bad]
        valid = {**scope, "capabilities": {"oob": GOOD}}
        runs.append(self.client(valid, *new, active=False))
        runs.append(self.client({**valid, "status": "paused"}, *new))
        runs.append(self.client({**valid, "out_of_scope": ["app.a.test"]}, *new))
        for run in runs:
            self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
            self.assertIn("oob is off", run.stderr)
        self.assertNotIn("ex-refused", json.dumps(self.dev.api("GET", "/api/tokens")[1]))

    def test_08_client_round_trip(self):
        scope = {"in_scope": ["app.a.test"], "capabilities": {"oob": GOOD}}
        run = self.client(scope, "new", "--engagement", "example-co", "--finding", "ex-client",
                          "--redirect-status", "302", "--redirect-to", "http://app.a.test/p",
                          "--redirect-host", "app.a.test")
        self.assertEqual(run.returncode, 0, run.stderr)
        row = json.loads(run.stdout)
        self.dev.request("GET", f"/{row['token']}", headers={"X-Probe": "\x1b[31m"})
        run = self.client(scope, "poll", row["token"])
        self.assertEqual(json.loads(run.stdout)["method"], "GET")
        self.assertNotIn("\x1b", run.stdout)
        listed = [json.loads(x) for x in self.client(scope, "list", "--engagement", "example-co").stdout.splitlines()]
        self.assertEqual([r["hits"] for r in listed if r["finding"] == "ex-client"], [1])
        self.assertEqual(self.client(scope, "revoke", row["token"]).returncode, 0)
        self.assertEqual(self.dev.request("GET", f"/{row['token']}")[0], 404)

    def test_99_requests_per_ip_are_capped(self):
        row = self.dev.token()
        codes = [self.dev.request("GET", "/nothing")[0] for _ in range(320)]
        self.assertEqual(set(codes), {404})
        self.assertEqual(self.dev.request("GET", f"/{row['token']}")[0], 404)
        self.assertEqual(self.dev.api("GET", "/api/tokens")[0], 404)


class Retention(unittest.TestCase):
    def test_alarm_deletes_without_any_request(self):
        dev = Dev(RETENTION_SECONDS=3)
        try:
            row = dev.token()
            dev.request("GET", f"/{row['token']}")
            self.assertEqual(len(dev.api("GET", f"/api/tokens/{row['token']}/hits")[1]), 1)
            deadline = time.time() + 20
            while "oob: purged 1" not in dev.log() and time.time() < deadline:
                time.sleep(0.5)
            self.assertIn("oob: purged 1", dev.log())
            self.assertEqual(dev.api("GET", "/api/tokens")[1], [])
            self.assertEqual(dev.api("GET", f"/api/tokens/{row['token']}/hits")[1], [])
        finally:
            dev.stop()


if __name__ == "__main__":
    unittest.main()
