"""Runs inside the mitmproxy image (see enforcer_test.py): fake origins on loopback, real mitmdump,
both listeners. platform.original_addr stands in for the iptables redirect of the transparent one."""
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path("/repo")
ADDON = Path(os.environ.get("ENFORCER_DIR", REPO / "tools" / "enforcer"))
sys.path.insert(0, str(ADDON))
HITS = []  # (time, origin, port, bytes)
TMP = Path(tempfile.mkdtemp())


# ---------- origins ----------
def make_certs():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    now = datetime.datetime.now(datetime.timezone.utc)

    def cert(subject, key, issuer, signer, exts):
        b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=30)))
        for ext, critical in exts:
            b = b.add_extension(ext, critical)
        return b.sign(signer, hashes.SHA256())

    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    usage = dict.fromkeys(("content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
                           "encipher_only", "decipher_only"), False)
    ca = cert("test-ca", ca_key, "test-ca", ca_key, [
        (x509.BasicConstraints(True, None), True),
        (x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, **usage), True),
        (x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)])
    names = ["a.test", "*.a.test", "evil.test", "other.test", "x.caido.io", "hackerone.com", "cdn.example.net",
             "oob.example.com"]
    leaf = cert("origin", key, "test-ca", ca_key, [
        (x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False),
        (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False),
        (x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)])
    pem = serialization.Encoding.PEM
    (TMP / "ca.pem").write_bytes(ca.public_bytes(pem))
    (TMP / "origin.pem").write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()) + leaf.public_bytes(pem))


def serve(ip, port, name, context):
    listener = socket.create_server((ip, port), backlog=64)

    def handle(c):
        try:
            if context:
                c = context.wrap_socket(c, server_side=True)
            c.settimeout(30)
            buf, ws = b"", False
            while True:
                data = c.recv(65536)
                if not data:
                    return
                if ws or not re.match(rb"[A-Z]+ ", buf + data):
                    HITS.append((time.monotonic(), name, port, data))
                    if not ws:
                        c.sendall(b"RAW-REPLY")
                    continue
                buf += data
                while b"\r\n\r\n" in buf:
                    head, _, rest = buf.partition(b"\r\n\r\n")
                    m = re.search(rb"(?i)content-length: (\d+)", head)
                    size = int(m.group(1)) if m else 0
                    if len(rest) < size:
                        break
                    buf = rest[size:]
                    HITS.append((time.monotonic(), name, port, head + b"\r\n\r\n" + rest[:size]))
                    key = re.search(rb"(?i)sec-websocket-key: (\S+)", head)
                    if key:
                        accept = base64.b64encode(hashlib.sha1(key.group(1) + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
                        c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                  b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
                        ws = True
                    else:
                        body = b"SERVED-BY " + name.encode()
                        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        except OSError:
            pass

    def loop():
        while True:
            c, _ = listener.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def start_origins():
    make_certs()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(TMP / "origin.pem")
    for ip, name in (("127.0.0.2", "EVIL"), ("127.0.0.3", "A"), ("127.0.0.9", "PRIVATE")):
        for port, tls in ((80, None), (443, context), (2222, None), (8443, context)):
            serve(ip, port, name, tls)


PATCH = """
from mitmproxy import platform
platform.original_addr = lambda sock: ('127.0.0.2', int(open(%r).read()))
platform.init_transparent_mode = lambda: None
"""

BASE_SCOPE = {
    "in_scope": ["a.test", "*.a.test", "127.0.0.3/32"],
    "out_of_scope": ["admin.a.test", "a.test/admin"],
    "support_hosts": ["cdn.example.net"],
    "rules": {"rate_limit_rps": 1000},
}
IDENTITY = {"headers": ["X-Prog: me"], "user_agent": "-BB-1"}
OPERATOR = {"platform_hosts": ["hackerone.com"], "oob": {"receiver_host": "oob.example.com"}}
QUOTE = "You may test race conditions with a small number of requests."


def cap(*hosts, **kw):
    return {"enabled": True, "quote": QUOTE, "source_url": "https://example.com/policy", "hosts": list(hosts), **kw}


ALL_CAPS = {name: cap("a.test", "w.a.test", "b.a.test") for name in ("race_burst", "scanner", "oob")}


# ---------- proxy ----------
class Proxy:
    def __init__(self, engagements=None, operator=OPERATOR, addon=ADDON):
        self.dir = Path(tempfile.mkdtemp(dir=TMP))
        for sub in ("bb/active", "bb/engagements", "log", "data", "addon"):
            (self.dir / sub).mkdir(parents=True)
        for f in [*Path(addon).glob("*.py"), *Path(addon).glob("*.sh")]:
            shutil.copy(f, self.dir / "addon")
        for slug, scope in (engagements if engagements is not None else {"t": BASE_SCOPE}).items():
            self.scope(slug, scope)
        if operator is not None:
            (self.dir / "data" / "operator.yaml").write_text(json.dumps(operator))
        self.original_port(80)
        self.proc = None
        self.start()

    def scope(self, slug, scope, identity=IDENTITY):
        d = self.dir / "bb" / "engagements" / slug
        d.mkdir(exist_ok=True)
        (d / "scope.yaml").write_text(scope if isinstance(scope, str) else json.dumps(scope))
        if identity is None:
            (d / "identity.json").unlink(missing_ok=True)
        else:
            (d / "identity.json").write_text(identity if isinstance(identity, str) else json.dumps(identity))
        (self.dir / "bb" / "active" / slug).touch()

    def original_port(self, port):
        (self.dir / "origport").write_text(str(port))

    def start(self):
        (self.dir / "patch.py").write_text(PATCH % str(self.dir / "origport"))
        env = dict(os.environ, BB_ROOT=str(self.dir / "bb"), BB_LOG=str(self.dir / "log"),
                   BB_DATA=str(self.dir / "data"), HOME=str(self.dir))
        self.output = open(self.dir / "mitm.txt", "a")
        self.proc = subprocess.Popen(
            ["sh", str(self.dir / "addon" / "start.sh"), "--mode=regular@8081", "--mode=transparent@8082",
             f"--set=confdir={TMP}/mitm", f"--set=ssl_verify_upstream_trusted_ca={TMP}/ca.pem",
             "-s", str(self.dir / "patch.py")], env=env, stdout=self.output, stderr=subprocess.STDOUT)
        for _ in range(150):
            if self.proc.poll() is not None:
                break
            try:
                for port in (8081, 8082):
                    socket.create_connection(("127.0.0.1", port), 1).close()
                time.sleep(0.3)  # the running hook follows the listeners
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("proxy did not start: " + (self.dir / "mitm.txt").read_text())

    def stop(self):
        self.proc.terminate()
        self.proc.wait(10)
        self.output.close()

    def log(self, **want):
        rows = [json.loads(line) for f in (self.dir / "log").glob("proxy-*.jsonl") for line in f.read_text().splitlines()]
        return [r for r in rows if all(r.get(k) == v for k, v in want.items())]


# ---------- client ----------
def read_response(s):
    buf = b""
    try:
        while b"\r\n\r\n" not in buf:
            d = s.recv(65536)
            if not d:
                break
            buf += d
        head, _, body = buf.partition(b"\r\n\r\n")
        m = re.search(rb"(?i)content-length: (\d+)", head)
        while m and len(body) < int(m.group(1)):
            d = s.recv(65536)
            if not d:
                break
            body += d
        status = re.match(rb"HTTP/\S+ (\d+)", head)
        return (int(status.group(1)) if status else 0), body.decode("latin1")
    except OSError as e:
        return 0, type(e).__name__


def message(method, target, host, headers, body):
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}", *(f"{k}: {v}" for k, v in headers.items())]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def dial(port, timeout=70):
    return socket.create_connection(("127.0.0.1", port), timeout)


def get(url, host=None, method="GET", headers={}, body=b""):
    """Plain HTTP through the regular listener."""
    with dial(8081) as s:
        s.sendall(message(method, url, host or url.split("/")[2], headers, body))
        return read_response(s)


def tunnel(target):
    s = dial(8081)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    status, _ = read_response(s)
    return s, status


def tls(s, sni):
    context = ssl._create_unverified_context()
    return context.wrap_socket(s, server_hostname=sni)


def https(host, path="/", sni=None, inner=None, target=None, method="GET", headers={}, body=b""):
    s, status = tunnel(target or f"{host}:443")
    if status != 200:
        s.close()
        return status, "CONNECT refused"
    with tls(s, sni or host) as t:
        t.sendall(message(method, path, inner or host, headers, body))
        return read_response(t)


def transparent(host, path="/", sni=None, headers={}, method="GET"):
    with dial(8082) as s:
        if sni:
            s = tls(s, sni)
        s.sendall(message(method, path, host, headers, b""))
        return read_response(s)


def h2(path="/", authority="a.test", method="GET", scheme="https", extra=(), sni="a.test", port=8081):
    """One HTTP/2 request, sent as written: the client library checks and rewrites nothing."""
    import h2.config
    import h2.connection
    import h2.events
    if port == 8081:
        s, status = tunnel(f"{sni}:443")
        if status != 200:
            s.close()
            return status, "CONNECT refused"
    else:
        s = dial(port)
    context = ssl._create_unverified_context()
    context.set_alpn_protocols(["h2"])
    with context.wrap_socket(s, server_hostname=sni) as t:
        conn = h2.connection.H2Connection(h2.config.H2Configuration(
            header_encoding=None, validate_outbound_headers=False, normalize_outbound_headers=False))
        conn.initiate_connection()
        conn.send_headers(1, [(":method", method), (":authority", authority), (":scheme", scheme),
                              (":path", path), *extra], end_stream=True)
        t.sendall(conn.data_to_send())
        status, body = 0, b""
        t.settimeout(15)
        try:
            while data := t.recv(65536):
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.ResponseReceived):
                        status = int(dict(event.headers)[b":status"])
                    elif isinstance(event, h2.events.DataReceived):
                        body += event.data
                    elif isinstance(event, (h2.events.StreamEnded, h2.events.StreamReset,
                                            h2.events.ConnectionTerminated)):
                        return status, body.decode("latin1")
                t.sendall(conn.data_to_send())
        except OSError:
            pass
        return status, body.decode("latin1")


class Case(unittest.TestCase):
    proxy = None

    def run_proxy(self, *args, **kw):
        p = Proxy(*args, **kw)
        self.addCleanup(p.stop)
        return p

    def setUp(self):
        HITS.clear()

    def seen(self, origin=None):
        time.sleep(0.2)
        return [h for h in HITS if origin in (None, h[1])]

    def refused(self, result, status=403):
        self.assertEqual(result[0], status, result)
        self.assertEqual(self.seen(), [], "a refused request reached an origin")

    def served(self, result, origin="A"):
        self.assertEqual(result, (200, f"SERVED-BY {origin}"))
        sent = self.seen(origin)[-1][3].decode("latin1")
        HITS.clear()
        return sent


# ---------- tests ----------
class Core(Case):
    """I1-I4, I9 and the plain allow path."""
    scope = BASE_SCOPE

    @classmethod
    def setUpClass(cls):
        cls.proxy = Proxy({"t": cls.scope})

    @classmethod
    def tearDownClass(cls):
        cls.proxy.stop()

    def setUp(self):
        super().setUp()
        self.proxy.original_port(80)

    def test_allowed_both_listeners_with_identity(self):
        for send in (lambda: get("http://a.test/x"), lambda: https("a.test", "/x"), lambda: transparent("t.a.test")):
            sent = self.served(send())
            self.assertIn("X-Prog: me", sent)
            self.assertIn("-BB-1", sent)
        rows = self.proxy.log(ev="response")
        self.assertTrue([r for r in rows if r.get("transparent")], rows[-3:])

    def test_control_headers_are_stripped(self):
        self.assertNotIn("x-bb-", self.served(get("http://a.test/", headers={"X-BB-Anything": "1"})).lower())

    def test_i1_host_header_cannot_pick_the_destination(self):
        self.refused(get("http://evil.test/x", host="b.a.test"))
        self.refused(https("a.test", inner="b.a.test"), 421)
        self.refused(transparent("evil.test"))
        self.assertIn("Host: t.a.test", self.served(transparent("t.a.test")))  # not the original (EVIL) address
        self.proxy.original_port(443)
        self.refused(transparent("b.a.test", sni="evil.test"), 421)
        self.refused(https("a.test", sni="b.a.test"), 421)

    def test_i2_caido_names_skip_nothing(self):
        self.refused(https("a.test", "/admin", sni="x.caido.io"), 421)
        self.refused(transparent("x.caido.io"))
        self.proxy.original_port(443)
        self.served(transparent("evil.test", sni="x.caido.io"))  # pass-through, connected by the SNI name
        self.assertTrue(self.proxy.log(ev="passthrough", host="x.caido.io"))

    def test_i3_raw_tcp_is_not_relayed(self):
        self.refused((tunnel("a.test:2222")[1], ""))
        s, status = tunnel("a.test:443")
        self.assertEqual(status, 200)
        s.settimeout(3)
        s.sendall(b"SSH-2.0-probe\r\n")
        read_response(s)
        s.close()
        self.proxy.original_port(2222)
        with dial(8082, 3) as t:
            t.sendall(b"SSH-2.0-probe\r\n")
            read_response(t)
        self.assertEqual(self.seen(), [])
        self.refused(get("http://a.test:2222/"))

    def test_i4_pass_hosts_are_exact_and_443_only(self):
        for host in ("hackerone.com", "cdn.example.net"):
            sent = self.served(https(host))
            self.assertNotIn("X-Prog", sent)
            self.refused(get(f"http://{host}/"))
        self.refused(https("x.hackerone.com"))
        self.refused(https("x.okta.com"))
        self.refused(transparent("x.okta.com"))
        self.refused(https("a.test", "/", inner="hackerone.com"), 421)

    def test_i9_path_spellings(self):
        for path in ("/admin", "/admin/x", "/ADMIN", "/%61dmin", "/%2561dmin", "//admin", "/./admin",
                     "/x/../admin", "/x/%2e%2e/admin", "/x/..;/admin", "/admin;a=1", "/%5cadmin", "/x%2f..%2fadmin"):
            with self.subTest(path=path):
                self.refused(get("http://a.test" + path))
                self.refused(https("a.test", path))
        self.served(get("http://a.test/public?next=/admin"))

    def test_log_redacts_secrets(self):
        self.served(get("http://a.test/cb?code=sup3rsecret&id=7"))
        self.served(get("http://a.test/reset/Zm9vYmFyYmF6cXV4MTIz"))
        urls = json.dumps(self.proxy.log(ev="response"))
        self.assertIn("code=REDACTED&id=7", urls)
        self.assertNotIn("sup3rsecret", urls)
        self.assertNotIn("Zm9vYmFy", urls)


class Targets(Case):
    """Every part of a request that names what is asked for must be the part that was checked."""

    def setUp(self):
        super().setUp()
        self.proxy = self.run_proxy({"t": BASE_SCOPE})

    def test_absolute_form_targets_are_refused(self):
        for target in ("https://a.test/admin", "https://admin.a.test/", "https://evil.test/x", "*"):
            with self.subTest(target=target):
                HITS.clear()
                self.refused(https("a.test", target))
                self.refused(h2(target))
        self.proxy.original_port(443)
        for target in ("https://a.test/admin", "http://a.test/x", "http://evil.test/x", "*"):
            with self.subTest(transparent=target):
                HITS.clear()
                self.refused(transparent("a.test", target, sni="a.test"))
                self.refused(h2(target, port=8082))

    def test_allowed_shapes_still_pass(self):
        self.assertTrue(self.served(https("a.test", "*", method="OPTIONS")).startswith("OPTIONS * HTTP/1.1"))
        self.assertTrue(self.served(h2("/x")).startswith("GET /x HTTP/1.1"))
        self.assertTrue(self.served(transparent("a.test", "/x")).startswith("GET /x HTTP/1.1"))

    def test_a_second_host_header_does_not_reach_the_origin(self):
        self.assertNotEqual(h2("/x", extra=[("host", "admin.a.test")])[0], 200)  # mitmproxy's h2 layer
        self.assertEqual(self.seen(), [])

    def test_request_line_injection_over_http2(self):
        for kw in ({"path": "/public /admin"}, {"method": "GET /admin"}, {"path": "/x HTTP/1.1\r\nHost: evil.test"},
                   {"extra": [("x-a", "1\r\n\r\nGET /admin HTTP/1.1")]}):
            with self.subTest(**{k: str(v) for k, v in kw.items()}):
                HITS.clear()
                self.assertNotEqual(h2(**kw)[0], 200)
                self.assertEqual(self.seen(), [])

    def test_coalesced_requests_get_421(self):
        self.refused(h2("/", authority="b.a.test"), 421)
        self.proxy.original_port(443)
        self.refused(h2("/", authority="b.a.test", port=8082), 421)
        self.refused(h2("/", authority="b.a.test", scheme="http"), 421)


class LogAndRevocation(Case):
    def open_socket(self):
        s = dial(8081)
        s.sendall(message("GET", "http://w.a.test/ws", "w.a.test", {
            "Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}, b""))
        self.assertEqual(read_response(s)[0], 101)
        HITS.clear()
        return s

    def test_revoked_websocket_frame_is_not_relayed(self):
        p = self.run_proxy()
        with self.open_socket() as s:
            p.scope("t", dict(BASE_SCOPE, out_of_scope=["w.a.test"]))
            time.sleep(6)
            s.sendall(b"\x81\x82\0\0\0\0hi")
            time.sleep(1)
        self.assertEqual([h for h in self.seen() if h[3][:1] != b"\x88"], [])  # only the close frame
        self.assertTrue(p.log(ev="websocket", blocked="out of scope"))

    def test_a_request_line_is_written_before_forwarding(self):
        p = self.run_proxy()
        self.served(get("http://a.test/x?code=sup3rsecret"))
        self.served(https("hackerone.com"))
        rows = p.log(ev="request")
        self.assertEqual([r["host"] for r in rows], ["a.test", "hackerone.com"])
        self.assertNotIn("sup3rsecret", json.dumps(rows))
        # consumers count every line that carries "engagement": only the outcome may
        self.assertFalse([r for r in rows if "engagement" in r])

    def test_no_log_no_request(self):
        p = self.run_proxy()
        shutil.rmtree(p.dir / "log")
        self.refused(get("http://a.test/nolog"), 502)
        self.refused(https("a.test", "/nolog"), 502)
        self.refused(https("hackerone.com"), 502)

    def test_revoked_while_waiting_for_a_token(self):
        p = self.run_proxy({"t": dict(BASE_SCOPE, rules={"rate_limit_rps": 0.1})})
        self.served(get("http://a.test/1"))
        result = []
        waiting = threading.Thread(target=lambda: result.append(get("http://a.test/2")))
        waiting.start()
        time.sleep(1)
        p.scope("t", dict(BASE_SCOPE, out_of_scope=["a.test"]))
        waiting.join()
        self.refused(result[0])


class Exclusions(Case):
    T = {"in_scope": ["*.a.test", "127.0.0.3/32"]}
    Z = {"in_scope": ["other.test"], "out_of_scope": ["b.a.test"]}

    def restart(self, p):
        p.stop()
        p.start()

    def test_a_damaged_file_keeps_its_exclusions_across_restarts(self):
        p = self.run_proxy({"t": self.T, "z": self.Z})
        self.refused(get("http://b.a.test/"))
        scope_file = p.dir / "bb" / "engagements" / "z" / "scope.yaml"
        damaged = {"bad entry": dict(self.Z, out_of_scope=["b.a.test (panel)"]), "empty": "", "no entries": {},
                   "broken yaml": "in_scope: [\n", "not a mapping": "- a\n",
                   "misspelt key": {"in_scope": ["other.test"], "out-of-scope": ["b.a.test"]}, "missing": None}
        for name, scope in damaged.items():
            with self.subTest(name):
                if scope is None:
                    scope_file.unlink()
                else:
                    p.scope("z", scope)
                self.restart(p)
                self.refused(get("http://b.a.test/"))
                self.served(get("http://t.a.test/"))
        union = json.loads((p.dir / "data" / "active-scope.yaml").read_text())
        self.assertIn("b.a.test", union["out_of_scope"])
        p.scope("z", {"in_scope": ["other.test"]})  # a good file without the entry drops it
        self.restart(p)
        self.served(get("http://b.a.test/"))

    def test_emptied_while_running(self):
        p = self.run_proxy({"t": self.T, "z": self.Z})
        p.scope("z", "")
        time.sleep(6)
        self.refused(get("http://b.a.test/"))


class CoreWithEveryCapability(Core):
    """Nothing above may change when all capabilities are on."""
    scope = dict(BASE_SCOPE, capabilities=ALL_CAPS)


class ScopeFiles(Case):
    """I5 and I8: what cannot be parsed narrows, never widens."""

    def test_unparsable_entries_disable_the_engagement(self):
        p = self.run_proxy({"t": BASE_SCOPE})
        cases = [("in_scope", "*.a.test"), ("in_scope", ["*"]), ("in_scope", ["*.test"]), ("in_scope", [{"a": 1}]),
                 ("out_of_scope", ["admin.a.test (admin panel)"]), ("out_of_scope", [".admin.a.test"]),
                 ("out_of_scope", ["https://admin.a.test?x"]), ("support_hosts", ["*.example.net"]),
                 ("tcp_targets", ["a.test"])]
        for i, (key, value) in enumerate(cases):
            p.scope(f"e{i}", {"in_scope": ["other.test"], key: value})
        time.sleep(6)
        self.refused(get("http://other.test/"))
        self.served(get("http://a.test/"))  # the good engagement is unaffected
        text = json.dumps(p.log(ev="config"))
        for i in range(len(cases)):
            self.assertIn(f"engagement e{i} DISABLED", text)

    def test_normalised_exclusions_paths_ports_and_cross_engagement(self):
        self.run_proxy({"a": {"in_scope": ["https://a.test/app/*", "b.a.test:8443", "*.a.test", "127.0.0.3/32"],
                              "out_of_scope": ["t.a.test.", "w.a.test"]},
                        "b": {"in_scope": ["*.a.test", "t.a.test"]}})
        self.refused(get("http://t.a.test/"))
        self.refused(get("http://w.a.test/"))  # excluded by a, although b includes it
        self.refused(get("http://a.test/other"))
        self.refused(get("http://a.test/app/%2e%2e/other"))
        self.served(get("http://a.test/app/x"))
        self.served(get("http://b.a.test/"))  # b has no port restriction
        self.refused(get("http://r0.a.test:8443/"))

    def test_named_port(self):
        self.run_proxy({"t": {"in_scope": ["https://a.test:8443", "127.0.0.3/32"]}})
        self.refused((tunnel("a.test:443")[1], ""))
        self.served(https("a.test", target="a.test:8443", inner="a.test:8443"))

    def test_broken_yaml_and_identity_deny(self):
        p = self.run_proxy({"t": BASE_SCOPE, "u": {"in_scope": ["other.test"]}})
        p.scope("t", "in_scope: [a.test]\n  bad: [unclosed\n")
        p.scope("u", {"in_scope": ["other.test"]}, identity='{"headers": ["X-Prog: me"],}')
        time.sleep(6)
        for _ in range(3):
            self.refused(get("http://evil.test/y"))
        self.refused(get("http://a.test/"))
        self.refused(get("http://other.test/"))

    def test_exception_in_a_hook_denies(self):
        p = self.run_proxy({"t": dict(BASE_SCOPE, capabilities={"scanner": cap("a.test")})})
        (p.dir / "data" / "scan-budget.json").write_text("not json")
        self.refused(get("http://a.test/"), 502)

    def test_editing_the_addon_changes_nothing_and_a_broken_one_does_not_start(self):
        p = self.run_proxy()
        (p.dir / "addon" / "enforcer.py").write_text("syntax error(\n")
        time.sleep(2)
        self.refused(get("http://evil.test/"))
        self.served(get("http://a.test/"))
        p.stop()
        with self.assertRaisesRegex(RuntimeError, "SyntaxError"):
            p.start()

    def test_active_scope_is_written_at_startup(self):
        p = self.run_proxy({"t": dict(BASE_SCOPE, capabilities={"scanner": cap("a.test")})})
        union = json.loads((p.dir / "data" / "active-scope.yaml").read_text())
        self.assertEqual(union["capabilities"], {"t": {"scanner": {"hosts": ["a.test"]}}})
        self.assertIn("a.test", union["in_scope"])

    def test_private_answers_need_to_be_listed(self):
        p = self.run_proxy({"t": {"in_scope": ["*.a.test"]}})
        self.refused(get("http://rebind.a.test/"), 502)
        self.refused(get("http://b.a.test/"), 502)
        p.scope("t", {"in_scope": ["*.a.test", "127.0.0.9/32"]})
        time.sleep(6)
        self.served(get("http://rebind.a.test/"), "PRIVATE")


class Keys(Case):
    def test_misspelt_keys_disable_and_unknown_keys_warn(self):
        p = self.run_proxy({"t": BASE_SCOPE})
        for i, key in enumerate(("out-of-scope", "out_scope", "Out_Of_Scope", "inscope", "capability")):
            p.scope(f"e{i}", {"in_scope": ["other.test"], key: ["x.a.test"]})
        p.scope("w", {"in_scope": ["w.a.test"], "notes": "x", "target": "a.test", "scope_notes": "x"}, identity=None)
        for i, key in enumerate(("rate_limit", "rate-limit-rps", "port")):
            p.scope(f"r{i}", {"in_scope": ["other.test"], "rules": {key: 0.1}})
        p.scope("k", {"in_scope": ["b.a.test"], "rules": {"allow_active": True, "scanners": False}})
        time.sleep(6)
        self.refused(get("http://other.test/"))
        self.served(get("http://w.a.test/"), "A")
        self.served(get("http://b.a.test/"), "A")
        messages = [r["message"] for r in p.log(ev="config")]
        for i in range(5):
            self.assertTrue([m for m in messages if m.startswith(f"engagement e{i} DISABLED")], messages)
        for i in range(3):
            self.assertTrue([m for m in messages if m.startswith(f"engagement r{i} DISABLED")], messages)
        self.assertEqual(sorted(m.split(":")[1].strip() for m in messages if m.startswith("engagement w:")),
                         ["identity.json", "notes"])
        lint = lambda slug: subprocess.run(
            [sys.executable, str(REPO / "tools" / "scope-lint"), str(p.dir / "bb" / "engagements" / slug / "scope.yaml")],
            capture_output=True, text=True)
        self.assertEqual(lint("e0").returncode, 1, lint("e0").stdout)
        run = lint("w")
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertIn("warning: notes", run.stdout)
        self.assertIn("warning: identity.json", run.stdout)


class Gate(Case):
    def test_tcpgate_exact_targets_and_no_unlisted_private_answers(self):
        p = self.run_proxy({"t": {"tcp_targets": ["b.a.test:2222"]}})
        env = dict(os.environ, BB_ROOT=str(p.dir / "bb"), BB_LOG=str(p.dir / "log"), BB_DATA=str(p.dir / "data"))
        gate = subprocess.Popen([sys.executable, str(p.dir / "addon" / "tcpgate.py")], env=env)
        self.addCleanup(lambda: (gate.terminate(), gate.wait(10)))

        def socks(host, port):
            for _ in range(50):
                try:
                    s = dial(1081, 5)
                    break
                except OSError:
                    time.sleep(0.1)
            with s:
                s.sendall(b"\x05\x01\x00")
                s.recv(2)
                s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + port.to_bytes(2, "big"))
                return s.recv(10)[1]

        self.assertEqual(socks("evil.test", 2222), 2)   # not a target
        self.assertEqual(socks("b.a.test", 2222), 4)    # resolves to loopback, not listed
        p.scope("t", {"tcp_targets": ["b.a.test:2222"], "in_scope": ["127.0.0.3/32"]})
        self.assertEqual(socks("b.a.test", 2222), 0)

    def test_no_operator_file_means_no_pass_hosts(self):
        self.run_proxy(operator=None)
        self.refused(https("hackerone.com"))


class Rate(Case):
    """I10."""

    def test_wildcard_hosts_share_the_engagement_bucket(self):
        self.run_proxy({"t": dict(BASE_SCOPE, rules={"rate_limit_rps": 2})})
        start = time.monotonic()
        for i in range(8):
            self.served(get(f"http://r{i}.a.test/"))
        self.assertGreater(time.monotonic() - start, 2.5)

    def test_websocket_frames_are_charged(self):
        p = self.run_proxy({"t": dict(BASE_SCOPE, rules={"rate_limit_rps": 10})})
        with dial(8081) as s:
            s.sendall(message("GET", "http://w.a.test/ws", "w.a.test", {
                "Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}, b""))
            self.assertEqual(read_response(s)[0], 101)
            HITS.clear()
            start = time.monotonic()
            s.sendall(b"\x81\x82\0\0\0\0hi" * 30)
            time.sleep(4)
        arrivals = [h[0] - start for h in HITS]
        self.assertGreater(max(arrivals), 1.5, "30 frames at 10 rps arrived at once")
        self.assertEqual(sum(len(h[3]) for h in HITS), 30 * 8)
        self.assertEqual(len(p.log(ev="websocket", from_client=True)), 30)

    def test_a_page_load_at_the_default_rate_waits_instead_of_failing(self):
        self.run_proxy({"t": dict(BASE_SCOPE, rules={"rate_limit_rps": 1})})
        results = [None] * 18
        threads = [threading.Thread(target=lambda i=i: results.__setitem__(i, get(f"http://a.test/i{i}")))
                   for i in range(len(results))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual({r[0] for r in results}, {200}, results)

    def test_impossible_rates_disable(self):
        p = self.run_proxy({})
        for i, rps in enumerate(("nan", "inf", 0, -1, "0.2/s", "5/min", True)):
            p.scope(f"e{i}", dict(BASE_SCOPE, rules={"rate_limit_rps": rps}))
        time.sleep(6)
        self.refused(get("http://a.test/"))


# ---------- capabilities ----------
BAD_CAPS = {
    "absent": None,
    "string true": cap("a.test", enabled="true"),
    "no quote": cap("a.test", quote=""),
    "http url": cap("a.test", source_url="http://example.com/policy"),
    "host not listed": cap("b.a.test"),
    "host out of scope": cap("evil.test"),
    "wildcard host": cap("*.a.test"),
    "not a mapping": "yes",
}


def burst(n, size=None, ident="r1", host="a.test", delay_last=0, before_last=None, path="/race"):
    """Send n members of a burst declared with size, each on its own connection, concurrently."""
    results = [None] * n

    def one(i):
        results[i] = get(f"http://{host}{path}", headers={"X-BB-Race": f"{ident};n={size or n}"})

    threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for i, t in enumerate(threads):
        if i == n - 1 and delay_last:
            time.sleep(delay_last)
            before_last()
        t.start()
    for t in threads:
        t.join()
    return results


class Race(Case):
    def scope(self, capability=None, **kw):
        capability = cap("a.test", "b.a.test") if capability is None else capability
        return dict(BASE_SCOPE, capabilities={"race_burst": capability}, **kw)

    def test_capability_evidence(self):
        for name, bad in BAD_CAPS.items():
            with self.subTest(name):
                p = Proxy({"t": dict(BASE_SCOPE, capabilities={} if bad is None else {"race_burst": bad})})
                try:
                    HITS.clear()
                    for status, _ in burst(2):
                        self.assertEqual(status, 403)
                    self.assertEqual(self.seen(), [])
                    self.served(get("http://a.test/"))
                finally:
                    p.stop()

    def test_burst_passes_with_identity_then_cools_down_across_restart(self):
        p = self.run_proxy({"t": self.scope(rules={"rate_limit_rps": 0.25})})  # 20 tokens: over MAX_WAIT
        self.assertEqual({r[0] for r in burst(20)}, {200})
        hits = self.seen()
        self.assertEqual(len(hits), 20)
        for h in hits:
            self.assertIn(b"X-Prog: me", h[3])
            self.assertIn(b"-BB-1", h[3])
            self.assertNotIn(b"x-bb-race", h[3].lower())
        print(f"\n  race spread at the origin, 20 members: {(max(h[0] for h in hits) - min(h[0] for h in hits)) * 1000:.1f} ms")
        log = p.log(ev="response", race="r1")
        self.assertEqual(sorted(r["index"] for r in log), list(range(1, 21)))
        self.assertEqual(len({r["released"] for r in log}), 1)
        self.assertTrue(all(r["arrived"] <= r["released"] for r in log))
        HITS.clear()
        self.refused(burst(2, ident="r2")[0], 429)
        self.refused(get("http://a.test/"), 429)  # the burst was charged to the normal bucket
        p.stop()
        p.start()
        result = burst(2, ident="r3")
        self.assertEqual({r[0] for r in result}, {429}, result)
        self.assertIn("cooling down", result[0][1])

    def test_limits(self):
        self.run_proxy({"t": self.scope()})
        self.assertEqual({r[0] for r in burst(21)}, {403})
        self.assertEqual({r[0] for r in burst(2, size=21)}, {403})
        self.refused(burst(1, size=2, host="t.a.test")[0])  # host not listed
        self.assertEqual(self.seen(), [])

    def test_scope_file_may_only_lower_the_cap(self):
        self.run_proxy({"t": self.scope(cap("a.test", max=50))})
        self.assertEqual({r[0] for r in burst(21)}, {403})
        self.assertEqual({r[0] for r in burst(20)}, {200})

    def test_lower_cap(self):
        self.run_proxy({"t": self.scope(cap("a.test", max=3))})
        self.assertEqual({r[0] for r in burst(4)}, {403})

    def test_incomplete_burst_is_refused_whole(self):
        self.run_proxy({"t": self.scope()})
        self.assertEqual({r[0] for r in burst(3, size=4)}, {429})
        self.assertEqual(self.seen(), [])

    def test_extra_member_and_second_host_are_refused(self):
        self.run_proxy({"t": self.scope()})
        results = burst(5, size=4)
        self.assertEqual(sorted(r[0] for r in results), [200, 200, 200, 200, 429])
        self.assertEqual(len(self.seen()), 4)

    def test_one_host_per_burst(self):
        self.run_proxy({"t": self.scope()})
        other = []
        results = burst(2, size=2, delay_last=0.5,
                        before_last=lambda: other.append(burst(1, size=2, host="b.a.test")[0]))
        self.assertEqual(other[0][0], 429, other)
        self.assertEqual({r[0] for r in results}, {200})

    def test_revoked_during_the_hold(self):
        p = self.run_proxy({"t": self.scope()})
        results = burst(3, delay_last=1.0, before_last=lambda: p.scope("t", BASE_SCOPE))
        self.assertEqual({r[0] for r in results} - {403, 429}, set(), results)
        self.assertEqual(self.seen(), [])


class Scanner(Case):
    OPERATOR = dict(OPERATOR, scanner={"distinct_paths": 5, "budget_per_day": 8})

    def test_tripwire_without_the_capability(self):
        for name, bad in BAD_CAPS.items():
            with self.subTest(name):
                p = Proxy({"t": dict(BASE_SCOPE, capabilities={} if bad is None else {"scanner": bad})}, self.OPERATOR)
                try:
                    for i in range(5):
                        self.served(get(f"http://a.test/p{i}"))
                    self.refused(get("http://a.test/p5"), 429)
                    self.refused(https("a.test", "/p6"), 429)
                    self.served(get("http://a.test/p0?again"))
                finally:
                    p.stop()

    def test_capability_lifts_the_tripwire_and_sets_a_budget(self):
        p = self.run_proxy({"t": dict(BASE_SCOPE, capabilities={"scanner": cap("a.test")})}, self.OPERATOR)
        for i in range(8):
            self.served(get(f"http://a.test/p{i}"))
        self.refused(get("http://a.test/p8"), 429)
        p.stop()
        p.start()
        self.refused(get("http://a.test/p9"), 429)


class Oob(Case):
    TOKEN, OLD = "0" * 31 + "a", "0" * 31 + "b"

    def proxy_with(self, capability):
        scope = dict(BASE_SCOPE, capabilities={} if capability is None else {"oob": capability})
        p = Proxy({"t": scope})
        self.addCleanup(p.stop)
        (p.dir / "bb" / "engagements" / "t" / "oob-tokens.json").write_text(json.dumps(
            [{"token": self.TOKEN, "expires": time.time() + 600}, {"token": self.OLD, "expires": time.time() - 1}]))
        p.stop()
        p.start()
        return p

    def payloads(self, token):
        url = f"https://oob.example.com/{token}"
        return [lambda: get(f"http://a.test/?u={url}"), lambda: get("http://a.test/", headers={"Referer": url}),
                lambda: get("http://a.test/", method="POST", body=json.dumps({"u": url}).encode()),
                lambda: get("http://a.test/?u=https%253A%252F%252Foob.example.com%252F" + token)]

    def test_off_means_no_payload_and_no_polling(self):
        for name, bad in BAD_CAPS.items():
            with self.subTest(name):
                p = self.proxy_with(bad)
                try:
                    HITS.clear()
                    for send in self.payloads(self.TOKEN):
                        self.refused(send())
                    # "host not listed" is oob on for another host: payloads here stay refused, polling is fine
                    if name != "host not listed":
                        self.refused(https("oob.example.com", f"/api/tokens/{self.TOKEN}/hits"))
                finally:
                    p.stop()

    def test_on_accepts_only_live_registered_tokens(self):
        p = self.proxy_with(cap("a.test"))
        for send in self.payloads(self.TOKEN):
            self.served(send())
        self.served(get(f"http://a.test/?u=http://{self.TOKEN}.oob.example.com/"))
        for token in (self.OLD, "f" * 32, ""):
            for send in self.payloads(token):
                self.refused(send())
        self.refused(get("http://a.test/?u=http://x.oast.pro/"))
        self.refused(get(f"http://b.a.test/?u=https://oob.example.com/{self.TOKEN}"))  # host not listed
        sent = self.served(https("oob.example.com", f"/api/tokens/{self.TOKEN}/hits",
                                 headers={"Authorization": "Bearer read-key"}))
        self.assertNotIn("X-Prog", sent)
        self.refused(https("oob.example.com", "/api/tokens", method="POST", body=b"{}"))
        log = json.dumps(p.log())
        self.assertNotIn("read-key", log)
        self.assertNotIn(self.TOKEN + "/hits", log)


class Units(Case):
    def test_validator_and_lint(self):
        from scope import capability_problem, norm_host, parse_entry, register_oob_token
        root = Path(tempfile.mkdtemp(dir=TMP))
        d = root / "engagements" / "t"
        d.mkdir(parents=True)
        (root / "active").mkdir()
        (root / "active" / "t").touch()
        for name in ("race_burst", "scanner", "oob"):
            for label, bad in [*BAD_CAPS.items(), ("valid", cap("a.test"))]:
                (d / "scope.yaml").write_text(json.dumps(
                    dict(BASE_SCOPE, capabilities={} if bad is None else {name: bad})))
                # b.a.test is in scope, so "host not listed" (a.test missing) is a valid block
                self.assertEqual(capability_problem(root, "t", name) == "", label in ("valid", "host not listed"),
                                 (name, label))
        (root / "engagements" / "u").mkdir()
        (root / "engagements" / "u" / "scope.yaml").write_text(json.dumps({"out_of_scope": ["a.test"]}))
        (root / "active" / "u").touch()
        self.assertIn("another engagement", capability_problem(root, "t", "oob"))
        self.assertEqual(norm_host("b\u00fccher.a.test"), "xn--bcher-kva.a.test")
        self.assertEqual(parse_entry("https://A.test./App/").port, None)
        register_oob_token(d, "a" * 32, "2999-01-01T00:00:00.000Z")
        self.assertEqual(json.loads((d / "oob-tokens.json").read_text())[0]["token"], "a" * 32)
        before = "in_scope:\n- a.test\nout_of_scope:\n- x.a.test (panel)\n- https://y.a.test?q\n"
        (d / "scope.yaml").write_text(before)
        run = subprocess.run([sys.executable, str(REPO / "tools" / "scope-lint"), str(d / "scope.yaml")],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertEqual(run.stdout.count("error: out_of_scope"), 2, run.stdout)
        self.assertEqual((d / "scope.yaml").read_text(), before)


if __name__ == "__main__":
    start_origins()
    unittest.main(verbosity=2)
