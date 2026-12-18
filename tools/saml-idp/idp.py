#!/usr/bin/env python3
"""Local SAML 2.0 test IdP for SP-initiated (and IdP-initiated) SSO tests.

Runs inside bb-toolbox (stdlib + cryptography only). It is OUR attacker/victim
IdP: the target SP never connects to it; the browser carries AuthnRequest and
Response (HTTP-Redirect / HTTP-POST bindings), so all target traffic still goes
browser -> Caido -> enforcer. Usage: notes/tools/saml-idp.md

  docker exec -i bb-toolbox python3 - --port 9444 < tools/saml-idp/idp.py
"""
import argparse, base64, datetime, hashlib, html, json, os, secrets, ssl, sys, urllib.parse, zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from defusedxml import ElementTree as SafeET
except ImportError:  # stdlib expat does not resolve external entities
    import xml.etree.ElementTree as SafeET
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_MD = "urn:oasis:names:tc:SAML:2.0:metadata"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
FMT_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
NAMEID_FORMATS = [FMT_EMAIL, "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
                  "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
                  "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"]
PREFIX = {NS_SAML: "saml", NS_SAMLP: "samlp", NS_MD: "md", NS_DS: "ds"}


# --- minimal element model whose serialisation IS its exclusive c14n form ---------
# Only used for XML we build ourselves: prefixed elements, unprefixed attributes,
# no comments/PIs, so exc-c14n reduces to: declare a prefix where it is first
# visibly used, attributes sorted by name, no self-closing tags, fixed escaping.
class E:
    def __init__(self, ns, tag, attrs=None, children=None, text=None):
        self.ns, self.tag, self.attrs, self.text = ns, tag, dict(attrs or {}), text
        self.children = list(children or [])

    def c14n(self, rendered=frozenset()):
        p = PREFIX[self.ns]
        decl = "" if (p, self.ns) in rendered else f' xmlns:{p}="{self.ns}"'
        rendered = rendered | {(p, self.ns)}
        attrs = "".join(f' {k}="{_esc_attr(v)}"' for k, v in sorted(self.attrs.items()))
        inner = _esc_text(self.text) if self.text is not None else ""
        inner += "".join(c.c14n(rendered) for c in self.children)
        return f"<{p}:{self.tag}{decl}{attrs}>{inner}</{p}:{self.tag}>"


def _esc_text(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#xD;")


def _esc_attr(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
            .replace("\t", "&#x9;").replace("\n", "&#xA;").replace("\r", "&#xD;"))


def S(tag, attrs=None, children=None, text=None):
    return E(NS_SAML, tag, attrs, children, text)


def DS(tag, attrs=None, children=None, text=None):
    return E(NS_DS, tag, attrs, children, text)


# --- keys --------------------------------------------------------------------------
def load_or_create_keys(state):
    os.makedirs(state, mode=0o700, exist_ok=True)
    kp, cp = os.path.join(state, "idp-key.pem"), os.path.join(state, "idp-cert.pem")
    if not os.path.exists(kp):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bb-test-saml-idp")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=3650))
                .sign(key, hashes.SHA256()))
        with open(kp, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        os.chmod(kp, 0o600)
        with open(cp, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kp, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), None)
    with open(cp, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return key, cert


def cert_b64(cert):
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


def sign(el, key, cert):
    """Enveloped RSA-SHA256 signature over el (by its ID), inserted after its Issuer."""
    digest = base64.b64encode(hashlib.sha256(el.c14n().encode()).digest()).decode()
    signed_info = DS("SignedInfo", children=[
        DS("CanonicalizationMethod", {"Algorithm": EXC_C14N}),
        DS("SignatureMethod", {"Algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}),
        DS("Reference", {"URI": "#" + el.attrs["ID"]}, [
            DS("Transforms", children=[
                DS("Transform", {"Algorithm": "http://www.w3.org/2000/09/xmldsig#enveloped-signature"}),
                DS("Transform", {"Algorithm": EXC_C14N})]),
            DS("DigestMethod", {"Algorithm": "http://www.w3.org/2001/04/xmlenc#sha256"}),
            DS("DigestValue", text=digest)])])
    sig = key.sign(signed_info.c14n().encode(), padding.PKCS1v15(), hashes.SHA256())
    signature = DS("Signature", children=[
        signed_info, DS("SignatureValue", text=base64.b64encode(sig).decode()),
        DS("KeyInfo", children=[DS("X509Data", children=[DS("X509Certificate", text=cert_b64(cert))])])])
    el.children.insert(1, signature)  # schema order: Issuer, Signature, ...


# --- SAML documents ----------------------------------------------------------------
def ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id():
    return "_" + secrets.token_hex(20)


def build_response(p, key, cert):
    """p: dict with issuer, acs, audience, nameid, nameid_format, attrs(list of (k,v)),
    in_response_to, sign ('assertion'|'response'|'both'|'none'), minutes, destination."""
    now = datetime.datetime.now(datetime.timezone.utc)
    later = now + datetime.timedelta(minutes=int(p.get("minutes") or 5))
    irt = {"InResponseTo": p["in_response_to"]} if p.get("in_response_to") else {}
    scd = dict(irt, NotOnOrAfter=ts(later), Recipient=p["acs"])
    grouped = {}  # one Attribute per name, repeated names become extra AttributeValues
    for k, v in p.get("attrs", []):
        grouped.setdefault(k, []).append(v)
    attr_els = [S("Attribute", {"Name": k, "NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"},
                  [S("AttributeValue", text=v) for v in vs]) for k, vs in grouped.items()]
    assertion = S("Assertion", {"ID": new_id(), "IssueInstant": ts(now), "Version": "2.0"}, [
        S("Issuer", text=p["issuer"]),
        S("Subject", children=[
            S("NameID", {"Format": p["nameid_format"]}, text=p["nameid"]),
            S("SubjectConfirmation", {"Method": "urn:oasis:names:tc:SAML:2.0:cm:bearer"},
              [S("SubjectConfirmationData", scd)])]),
        S("Conditions", {"NotBefore": ts(now - datetime.timedelta(minutes=2)), "NotOnOrAfter": ts(later)},
          [S("AudienceRestriction", children=[S("Audience", text=p["audience"])])]),
        S("AuthnStatement", {"AuthnInstant": ts(now), "SessionIndex": new_id()},
          [S("AuthnContext", children=[S("AuthnContextClassRef",
             text="urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")])])]
        + ([S("AttributeStatement", children=attr_els)] if attr_els else []))
    mode = p.get("sign", "assertion")
    if mode in ("assertion", "both"):
        sign(assertion, key, cert)
    resp = E(NS_SAMLP, "Response", dict(irt, ID=new_id(), IssueInstant=ts(now), Version="2.0",
                                        Destination=p.get("destination") or p["acs"]), [
        S("Issuer", text=p["issuer"]),
        E(NS_SAMLP, "Status", children=[E(NS_SAMLP, "StatusCode",
                                          {"Value": "urn:oasis:names:tc:SAML:2.0:status:Success"})]),
        assertion])
    if mode in ("response", "both"):
        sign(resp, key, cert)
    return '<?xml version="1.0" encoding="UTF-8"?>' + resp.c14n()


def metadata(entity_id, sso_url, cert):
    kd = E(NS_MD, "KeyDescriptor", {"use": "signing"}, [DS("KeyInfo", children=[
        DS("X509Data", children=[DS("X509Certificate", text=cert_b64(cert))])])])
    idp = E(NS_MD, "IDPSSODescriptor", {"WantAuthnRequestsSigned": "false",
            "protocolSupportEnumeration": "urn:oasis:names:tc:SAML:2.0:protocol"}, [kd] +
            [E(NS_MD, "NameIDFormat", text=f) for f in NAMEID_FORMATS] + [
            E(NS_MD, "SingleSignOnService", {"Binding": f"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-{b}",
                                             "Location": sso_url}) for b in ("Redirect", "POST")])
    return '<?xml version="1.0" encoding="UTF-8"?>' + E(NS_MD, "EntityDescriptor", {"entityID": entity_id}, [idp]).c14n()


def parse_authn_request(saml_request, redirect_binding):
    raw = base64.b64decode(saml_request)
    xml = zlib.decompress(raw, -15) if redirect_binding else raw
    root = SafeET.fromstring(xml)
    issuer = root.find(f"{{{NS_SAML}}}Issuer")
    pol = root.find(f"{{{NS_SAMLP}}}NameIDPolicy")
    return {"id": root.get("ID", ""), "acs": root.get("AssertionConsumerServiceURL", ""),
            "issuer": issuer.text.strip() if issuer is not None and issuer.text else "",
            "nameid_format": pol.get("Format", "") if pol is not None else "",
            "xml": xml.decode("utf-8", "replace")}


# --- HTTP --------------------------------------------------------------------------
PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>bb test SAML IdP</title>
<style>body{{font:14px sans-serif;max-width:820px;margin:20px auto;padding:0 16px}}
label{{display:block;margin-top:8px;font-weight:bold}}input,select,textarea{{width:100%;box-sizing:border-box}}
pre{{background:#eee;padding:8px;overflow-x:auto;white-space:pre-wrap}}</style></head><body>
<h2>bb test SAML IdP &mdash; issue assertion</h2>{note}
<form method="post" action="/login">
<input type="hidden" name="in_response_to" value="{irt}"><input type="hidden" name="relay_state" value="{relay}">
<label>Profile (from users.json)</label><select name="profile" id="profile"><option value="">(manual)</option>{profiles}</select>
<label>NameID</label><input name="nameid" id="nameid" value="{nameid}">
<label>NameID Format</label><select name="nameid_format" id="nameid_format">{formats}</select>
<label>Attributes (one name=value per line; repeat a name for multi-value)</label>
<textarea name="attrs" id="attrs" rows="5">{attrs}</textarea>
<label>ACS URL (Recipient, POST target)</label><input name="acs" value="{acs}">
<label>Audience (SP entityID)</label><input name="audience" value="{audience}">
<label>Issuer (IdP entityID)</label><input name="issuer" value="{issuer}">
<label>Destination (empty = ACS URL)</label><input name="destination" value="">
<label>Sign</label><select name="sign"><option>assertion</option><option>both</option><option>response</option><option>none</option></select>
<label>Validity (minutes)</label><input name="minutes" value="5">
<label><input type="checkbox" name="hold" value="1" style="width:auto"> Show the response instead of auto-posting it</label>
<p><button id="submit" type="submit">Issue and POST to ACS</button></p></form>
<details><summary>AuthnRequest</summary><pre>{req}</pre></details>
<script>const U={users};document.getElementById('profile').onchange=e=>{{const u=U[e.target.value];if(!u)return;
nameid.value=u.nameid||'';if(u.nameid_format)nameid_format.value=u.nameid_format;
attrs.value=Object.entries(u.attributes||{{}}).flatMap(([k,v])=>[].concat(v).map(x=>k+'='+x)).join('\\n');}};</script>
</body></html>"""

POST_FORM = """<!doctype html><html><head><meta charset="utf-8"><title>SAML POST</title></head>
<body{onload}><form method="post" action="{acs}"><input type="hidden" name="SAMLResponse" value="{resp}">
{relay}<button id="post" type="submit">POST SAMLResponse to {acs_t}</button></form><pre>{xml}</pre></body></html>"""


class Handler(BaseHTTPRequestHandler):
    cfg = None

    def log_message(self, fmt, *a):
        sys.stderr.write("saml-idp: " + fmt % a + "\n")

    def _send(self, body, ctype="text/html; charset=utf-8", code=200):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
        c = self.cfg
        if u.path == "/metadata":
            return self._send(metadata(c["entity_id"], c["base"] + "/sso", c["cert"]), "application/samlmetadata+xml")
        if u.path == "/cert.pem":
            return self._send(c["cert"].public_bytes(serialization.Encoding.PEM).decode(), "text/plain")
        if u.path == "/sso":
            return self._login_page(q, redirect_binding=True)
        if u.path == "/idp-init":  # IdP-initiated: ?acs=...&audience=...[&relay=...]
            return self._login_page({"_acs": q.get("acs", ""), "_aud": q.get("audience", ""),
                                     "RelayState": q.get("relay", "")}, redirect_binding=True)
        if u.path == "/":
            return self._send(f"<p>bb test SAML IdP. entityID <code>{html.escape(c['entity_id'])}</code>. "
                              "<a href=/metadata>metadata</a> &middot; <a href=/cert.pem>cert</a> &middot; "
                              "<a href=/idp-init>IdP-initiated</a></p>")
        if u.path == "/_selftest/acs" and c.get("selftest"):
            return self._send(c.get("last_acs", ""), "text/plain")
        self._send("not found", "text/plain", 404)

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        f = self._form()
        if u.path == "/sso":
            return self._login_page(f, redirect_binding=False)
        if u.path == "/login":
            return self._issue(f)
        if u.path == "/_selftest/acs" and self.cfg.get("selftest"):
            self.cfg["last_acs"] = f.get("SAMLResponse", "") + "\n" + f.get("RelayState", "")
            return self._send("selftest ACS received", "text/plain")
        self._send("not found", "text/plain", 404)

    def _login_page(self, q, redirect_binding):
        c, req, note = self.cfg, {"id": "", "acs": "", "issuer": "", "nameid_format": "", "xml": ""}, ""
        if q.get("SAMLRequest"):
            try:
                req = parse_authn_request(q["SAMLRequest"], redirect_binding)
            except Exception as e:  # noqa: BLE001 - show the operator what failed
                note = f"<p style=color:red>Could not parse SAMLRequest: {html.escape(str(e))}</p>"
        acs = req["acs"] or q.get("_acs", "") or c.get("default_acs", "")
        aud = req["issuer"] or q.get("_aud", "") or c.get("default_audience", "")
        if req["xml"]:
            with open(os.path.join(c["state"], "log.jsonl"), "a") as fh:
                fh.write(json.dumps({"ts": ts(datetime.datetime.now(datetime.timezone.utc)),
                                     "ev": "authnrequest", "req": req}) + "\n")
        users = c["users"]
        first = next(iter(users.values()), {})
        fmt = req["nameid_format"] if req["nameid_format"] in NAMEID_FORMATS else first.get("nameid_format", FMT_EMAIL)
        a = lambda s: html.escape(s or "", quote=True)  # noqa: E731
        self._send(PAGE.format(
            note=note, irt=a(req["id"]), relay=a(q.get("RelayState", "")),
            profiles="".join(f"<option>{a(n)}</option>" for n in users),
            nameid=a(first.get("nameid", "")),
            formats="".join(f"<option{' selected' if x == fmt else ''}>{x}</option>" for x in NAMEID_FORMATS),
            attrs=a("\n".join(f"{k}={x}" for k, v in first.get("attributes", {}).items()
                              for x in (v if isinstance(v, list) else [v]))),
            acs=a(acs), audience=a(aud), issuer=a(c["entity_id"]), req=a(req["xml"]),
            users=json.dumps(users).replace("</", "<\\/")))

    def _issue(self, f):
        c = self.cfg
        if not f.get("acs") or not f.get("nameid"):
            return self._send("ACS URL and NameID are required", "text/plain", 400)
        attrs = [tuple(x.split("=", 1)) for x in f.get("attrs", "").splitlines() if "=" in x]
        p = {"issuer": f.get("issuer") or c["entity_id"], "acs": f["acs"], "audience": f.get("audience", ""),
             "nameid": f["nameid"], "nameid_format": f.get("nameid_format") or FMT_EMAIL,
             "attrs": [(k.strip(), v.strip()) for k, v in attrs], "in_response_to": f.get("in_response_to", ""),
             "sign": f.get("sign", "assertion"), "minutes": f.get("minutes", "5"),
             "destination": f.get("destination", "")}
        xml = build_response(p, c["key"], c["cert"])
        with open(os.path.join(c["state"], "log.jsonl"), "a") as fh:
            fh.write(json.dumps({"ts": ts(datetime.datetime.now(datetime.timezone.utc)),
                                 "ev": "response", "params": p, "xml": xml}) + "\n")
        relay = f.get("relay_state", "")
        self._send(POST_FORM.format(
            onload="" if f.get("hold") else ' onload="document.forms[0].submit()"',
            acs=html.escape(p["acs"], quote=True), acs_t=html.escape(p["acs"]),
            resp=base64.b64encode(xml.encode()).decode(),
            relay=f'<input type="hidden" name="RelayState" value="{html.escape(relay, quote=True)}">' if relay else "",
            xml=html.escape(xml) if f.get("hold") else ""))


def main():
    ap = argparse.ArgumentParser(description="bb local SAML test IdP")
    ap.add_argument("--port", type=int, default=9444)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--base", help="public base URL the browser uses (default http://127.0.0.1:PORT)")
    ap.add_argument("--entity-id", help="IdP entityID (default BASE/metadata)")
    ap.add_argument("--state", default=os.path.expanduser("~/.saml-idp"),
                    help="dir for key, cert, users.json, log.jsonl (per engagement: engagements/<slug>/work/saml-idp)")
    ap.add_argument("--acs", default="", help="default ACS URL for IdP-initiated logins")
    ap.add_argument("--audience", default="", help="default SP entityID for IdP-initiated logins")
    ap.add_argument("--tls", action="store_true",
                    help="serve HTTPS with the IdP cert (for SPs that refuse http:// SSO URLs)")
    ap.add_argument("--print-metadata", action="store_true", help="print metadata and exit")
    ap.add_argument("--selftest", action="store_true", help="enable /_selftest/acs (local test only)")
    a = ap.parse_args()
    base = (a.base or f"{'https' if a.tls else 'http'}://127.0.0.1:{a.port}").rstrip("/")
    key, cert = load_or_create_keys(a.state)
    up = os.path.join(a.state, "users.json")
    users = json.load(open(up)) if os.path.exists(up) else {}
    cfg = {"base": base, "entity_id": a.entity_id or base + "/metadata", "state": a.state, "key": key,
           "cert": cert, "users": users, "default_acs": a.acs, "default_audience": a.audience,
           "selftest": a.selftest}
    if a.print_metadata:
        print(metadata(cfg["entity_id"], base + "/sso", cert))
        return
    Handler.cfg = cfg
    fp = cert.fingerprint(hashes.SHA256()).hex(":").upper()
    sys.stderr.write(f"saml-idp: {base}  entityID={cfg['entity_id']}  SSO={base}/sso\n"
                     f"saml-idp: cert SHA-256 {fp}\nsaml-idp: state {a.state}, {len(users)} profile(s)\n")
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    if a.tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(a.state, "idp-cert.pem"), os.path.join(a.state, "idp-key.pem"))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
