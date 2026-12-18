#!/usr/bin/env python3
"""Self-test only: validate a SAMLResponse from idp.py the way a strict SP would
(python3-saml + xmlsec). No network. Needs a venv with python3-saml, see
notes/tools/saml-idp.md. Exit 0 = valid.

  check_response.py RESPONSE_B64_FILE IDP_CERT_PEM --acs URL --sp-entity ID --idp-entity ID [--request-id ID]
"""
import argparse, sys, urllib.parse
from onelogin.saml2.response import OneLogin_Saml2_Response
from onelogin.saml2.settings import OneLogin_Saml2_Settings

ap = argparse.ArgumentParser()
ap.add_argument("response_file")
ap.add_argument("cert_pem")
ap.add_argument("--acs", required=True)
ap.add_argument("--sp-entity", required=True)
ap.add_argument("--idp-entity", required=True)
ap.add_argument("--request-id")
a = ap.parse_args()

cert = "".join(l for l in open(a.cert_pem).read().splitlines() if "CERTIFICATE" not in l)
resp = open(a.response_file).read().split()[0]
settings = OneLogin_Saml2_Settings({
    "strict": True,
    "sp": {"entityId": a.sp_entity, "assertionConsumerService": {"url": a.acs}},
    "idp": {"entityId": a.idp_entity, "singleSignOnService": {"url": "http://unused.invalid/sso"}, "x509cert": cert},
    "security": {"wantAssertionsSigned": True}}, sp_validation_only=True)
u = urllib.parse.urlsplit(a.acs)
req = {"https": "on" if u.scheme == "https" else "off", "http_host": u.hostname,
       "server_port": str(u.port or (443 if u.scheme == "https" else 80)), "script_name": u.path, "post_data": {}}
r = OneLogin_Saml2_Response(settings, resp)
ok = r.is_valid(req, request_id=a.request_id, raise_exceptions=False)
print("VALID" if ok else "INVALID", r.get_error() or "", r.get_nameid() if ok else "", r.get_attributes() if ok else "")
sys.exit(0 if ok else 1)
