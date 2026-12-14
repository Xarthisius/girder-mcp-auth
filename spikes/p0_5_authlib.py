"""P0.5 spike: can authlib's server core carry the girder-mcp-auth design?

Run: pip install "authlib==1.9.11" && python -W ignore spikes/p0_5_authlib.py

In-memory stand-ins for the Girder collections; a fake request adapter shaped like what a
CherryPy/Girder adapter would build from cherrypy.request. Each check prints PASS/FAIL.
"""

import base64
import hashlib
import json
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import authlib
from authlib.oauth2 import AuthorizationServer, OAuth2Request
from authlib.oauth2.rfc6749 import ClientMixin, grants
from authlib.oauth2.rfc6749.errors import InvalidGrantError, InvalidRequestError, OAuth2Error


class InvalidTargetError(OAuth2Error):  # RFC 8707 §2 -- authlib has none
    error = "invalid_target"
from authlib.oauth2.rfc6749.requests import JsonRequest, BasicOAuth2Payload
from authlib.oauth2.rfc7009 import RevocationEndpoint
from authlib.oauth2.rfc7591 import ClientRegistrationEndpoint
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oauth2.rfc8414 import AuthorizationServerMetadata
from authlib.oauth2.rfc9207 import AuthorizationServerMetadata as IssMetadata
from authlib.oauth2.rfc9207 import IssuerParameter

ISSUER = "https://girder.example.org"
RESOURCES = {"https://mcp.example.org/mcp"}
LOOPBACK = {"localhost", "127.0.0.1", "[::1]"}

# --- "collections" ---------------------------------------------------------------------------
CLIENTS, CODES, ACCESS, REFRESH, GRANTS = {}, {}, {}, {}, {}
CIMD_DOCS = {  # what an SSRF-guarded fetch would return
    "https://claude.ai/oauth/claude-code-client-metadata": {
        "client_id": "https://claude.ai/oauth/claude-code-client-metadata",
        "client_name": "Claude Code",
        "redirect_uris": ["http://localhost/callback", "http://127.0.0.1/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
}


def canon(uri):
    s = urlsplit(uri)
    return f"{s.scheme.lower()}://{s.netloc.lower()}{s.path.rstrip('/')}"


def redirect_matches(requested, declared):
    if requested == declared:
        return True
    r, d = urlsplit(requested), urlsplit(declared)
    if r.scheme == d.scheme == "http" and r.hostname and r.hostname == d.hostname:
        host = r.hostname if ":" not in r.hostname else f"[{r.hostname}]"
        return host in LOOPBACK and r.path == d.path and r.query == d.query
    return False


class Client(ClientMixin):
    def __init__(self, meta):
        self.meta = meta

    def get_client_id(self):
        return self.meta["client_id"]

    def get_default_redirect_uri(self):
        return None  # always require redirect_uri

    def get_allowed_scope(self, scope):
        return scope or ""

    def check_redirect_uri(self, redirect_uri):
        return any(redirect_matches(redirect_uri, d) for d in self.meta["redirect_uris"])

    def check_client_secret(self, client_secret):
        return False

    def check_endpoint_auth_method(self, method, endpoint):
        return method == "none"

    def check_response_type(self, response_type):
        return response_type == "code"

    def check_grant_type(self, grant_type):
        return grant_type in self.meta.get("grant_types", ["authorization_code"])


def query_client(client_id):
    if client_id in CLIENTS:
        return CLIENTS[client_id]
    if client_id.startswith("https://") and client_id in CIMD_DOCS:  # CIMD (D13)
        doc = CIMD_DOCS[client_id]
        if doc.get("client_id") == client_id and doc.get("redirect_uris"):
            return Client(doc)
    return None


class Code(dict):
    def get_redirect_uri(self):
        return self["redirect_uri"]

    def get_scope(self):
        return self["scope"]


class S256Only(CodeChallenge):
    SUPPORTED_CODE_CHALLENGE_METHOD = ["S256"]
    DEFAULT_CODE_CHALLENGE_METHOD = "S256"

    def validate_code_challenge(self, grant, redirect_uri):
        data = grant.request.payload.data
        if not data.get("code_challenge") or data.get("code_challenge_method") != "S256":
            raise InvalidRequestError("PKCE with code_challenge_method=S256 is required")
        return super().validate_code_challenge(grant, redirect_uri)


def check_resource(request, redirect_uri=None):  # D18
    ctx = dict(redirect_uri=redirect_uri, state=request.payload.state) if redirect_uri else {}
    res = request.payload.data.get("resource")
    if res is None:
        if len(RESOURCES) == 1:
            return next(iter(RESOURCES))
        raise InvalidRequestError("Missing 'resource'", **ctx)
    if canon(res) not in RESOURCES:
        raise InvalidTargetError("Unknown resource", **ctx)
    return canon(res)


class CodeGrant(grants.AuthorizationCodeGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ["none"]

    def validate_authorization_request(self):
        uri = super().validate_authorization_request()
        self.request.mcp_resource = check_resource(self.request, uri)
        return uri

    def save_authorization_code(self, code, request):
        CODES[code] = Code(
            client_id=request.client.get_client_id(), redirect_uri=request.payload.redirect_uri,
            scope=request.payload.scope, user=request.user, resource=request.mcp_resource,
            code_challenge=request.payload.data["code_challenge"],
            code_challenge_method=request.payload.data["code_challenge_method"],
            exp=time.time() + 60,
        )

    def query_authorization_code(self, code, client):
        c = CODES.get(code)
        if c and c["client_id"] == client.get_client_id() and c["exp"] > time.time():
            return c

    def delete_authorization_code(self, authorization_code):
        for k, v in list(CODES.items()):
            if v is authorization_code:
                del CODES[k]

    def authenticate_user(self, authorization_code):
        return authorization_code["user"]

    def validate_token_request(self):
        super().validate_token_request()
        # 8707 on the token request must agree with the code
        if check_resource(self.request) != self.request.authorization_code["resource"]:
            raise InvalidGrantError("resource does not match the authorization request")
        self.request.mcp_resource = self.request.authorization_code["resource"]
        self.request.mcp_grant = GRANTS.setdefault(
            (self.request.authorization_code["user"], self.request.client.get_client_id()),
            secrets.token_hex(8))


class Challenge(S256Only):
    def get_authorization_code_challenge(self, c):
        return c["code_challenge"]

    def get_authorization_code_challenge_method(self, c):
        return c["code_challenge_method"]


class RefreshGrant(grants.RefreshTokenGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ["none"]
    INCLUDE_NEW_REFRESH_TOKEN = True

    def authenticate_refresh_token(self, refresh_token):
        h = hashlib.sha256(refresh_token.encode()).hexdigest()
        rt = REFRESH.get(h)
        if rt is None:
            return None
        if rt["spent"]:  # D5 reuse detection: revoke the whole grant
            revoke_grant(rt["grant"])
            return None
        self.request.mcp_resource, self.request.mcp_grant = rt["resource"], rt["grant"]
        return rt

    def authenticate_user(self, rt):
        return rt["user"]  # real code: User().verifyLogin (D16)

    def revoke_old_credential(self, rt):
        rt["spent"] = True


class Rt(dict):
    def get_scope(self):
        return self["scope"]

    def get_client_id(self):
        return self["client_id"]

    def check_client(self, client):
        return client.get_client_id() == self["client_id"]

    def is_expired(self):
        return False

    def is_revoked(self):
        return False


def revoke_grant(grant_id):
    for store in (ACCESS, REFRESH):
        for k in [k for k, v in store.items() if v["grant"] == grant_id]:
            del store[k]


class Revocation(RevocationEndpoint):
    CLIENT_AUTH_METHODS = ["none"]

    def query_token(self, token_string, token_type_hint):
        h = hashlib.sha256(token_string.encode()).hexdigest()
        return ACCESS.get(token_string) or REFRESH.get(h)

    def revoke_token(self, token, request):
        revoke_grant(token["grant"])


class Registration(ClientRegistrationEndpoint):
    def authenticate_token(self, request):
        return True  # open DCR (rate limits live outside)

    def get_server_metadata(self):
        return METADATA

    def generate_client_secret(self, request):
        return None  # public clients only (D6)

    def save_client(self, client_info, client_metadata, request):
        c = Client({**client_metadata, **client_info})
        CLIENTS[client_info["client_id"]] = c
        return c


class Iss(IssuerParameter):
    def get_issuer(self):
        return ISSUER


class GirderishRequest(OAuth2Request):
    """What the plugin builds from cherrypy.request: query args, form body params, headers."""

    def __init__(self, method, url, form, headers):
        super().__init__(method, url, headers=headers)
        self._args = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        self._form = form or {}
        self.payload = BasicOAuth2Payload({**self._args, **self._form})

    @property
    def args(self):
        return self._args

    @property
    def form(self):
        return self._form


class Resp:
    """Plugin side: becomes cherrypy.response.status/headers + body (or HTTPRedirect)."""

    def __init__(self, status, body, headers):
        self.status, self.body, self.headers = status, body, dict(headers)

    @property
    def location(self):
        return self.headers.get("Location")

    @location.setter
    def location(self, value):
        self.headers["Location"] = value

    def __getitem__(self, i):  # keep checks below tuple-shaped
        return (self.status, self.body, self.headers)[i]


class Server(AuthorizationServer):
    def query_client(self, client_id):
        return query_client(client_id)

    def save_token(self, token, request):
        rt = token.get("refresh_token")
        meta = dict(grant=request.mcp_grant, resource=request.mcp_resource,
                    client_id=request.client.get_client_id(), user=request.user,
                    scope=token.get("scope", ""))
        ACCESS[token["access_token"]] = meta  # real code: Girder Token + mcp sub-doc (D2)
        if rt:
            REFRESH[hashlib.sha256(rt.encode()).hexdigest()] = Rt(meta, spent=False)

    def create_oauth2_request(self, request):
        return GirderishRequest(*request)

    def create_json_request(self, request):
        method, url, body, headers = request
        r = JsonRequest(method, url, headers)
        r.payload = BasicOAuth2Payload(body)
        return r

    def handle_response(self, status, body, headers):
        return Resp(status, body, headers)

    def send_signal(self, name, *args, **kwargs):
        pass


def make_token(grant_type, client, user=None, scope=None, expires_in=None,
               include_refresh_token=True):
    t = {"token_type": "Bearer", "access_token": secrets.token_urlsafe(32),
         "expires_in": 3600, "scope": scope or ""}
    if include_refresh_token:
        t["refresh_token"] = secrets.token_urlsafe(48)
    return t


METADATA = {
    "issuer": ISSUER,
    "authorization_endpoint": f"{ISSUER}/api/v1/mcp_auth/authorize",
    "token_endpoint": f"{ISSUER}/api/v1/mcp_auth/token",
    "registration_endpoint": f"{ISSUER}/api/v1/mcp_auth/register",
    "revocation_endpoint": f"{ISSUER}/api/v1/mcp_auth/revoke",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "token_endpoint_auth_methods_supported": ["none"],
    "revocation_endpoint_auth_methods_supported": ["none"],
    "code_challenge_methods_supported": ["S256"],
    "scopes_supported": ["core.data.read", "core.user_info.read"],
    "client_id_metadata_document_supported": True,
    "authorization_response_iss_parameter_supported": True,
}

server = Server()
server.register_grant(CodeGrant, [Challenge(required=True)])
server.register_grant(RefreshGrant)
server.register_endpoint(Revocation)
server.register_endpoint(Registration)
server.register_extension(Iss())
server.register_token_generator("default", make_token)

# --- checks --------------------------------------------------------------------------------
results = []


def check(name, cond, detail=""):
    results.append(cond)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))


def pkce():
    v = secrets.token_urlsafe(48)
    c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    return v, c


def authorize(client_id, redirect_uri, challenge, method="S256", resource="https://mcp.example.org/mcp/",
              user="alice"):
    q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
         "state": "xyz", "scope": "core.data.read"}
    if challenge:
        q["code_challenge"] = challenge
    if method:
        q["code_challenge_method"] = method
    if resource:
        q["resource"] = resource
    req = ("GET", f"{ISSUER}/api/v1/mcp_auth/authorize?{urlencode(q)}", None, {})
    # real flow: GET validates + renders consent; consent POST issues the code
    try:
        grant = server.get_consent_grant(req, end_user=user)
    except Exception as e:  # OAuth2Error -> error redirect or 400
        resp = server.handle_error_response(server.create_oauth2_request(req), e)
        Iss().add_issuer_parameter(server, resp)  # not hooked on this path; plugin adds it
        return resp
    return server.create_authorization_response(grant.request, grant_user=user, grant=grant)


def token(form):
    req = ("POST", METADATA["token_endpoint"], form,
           {"Content-Type": "application/x-www-form-urlencoded"})
    return server.create_token_response(req)


def loc_params(resp):
    return {k: v[0] for k, v in parse_qs(urlsplit(resp[2]["Location"]).query).items()}


CC = "https://claude.ai/oauth/claude-code-client-metadata"
print(f"authlib {authlib.__version__}")

# metadata
try:
    m = AuthorizationServerMetadata(METADATA)
    m.validate(metadata_classes=[IssMetadata])
    check("RFC 8414 + 9207 metadata validates (with non-standard CIMD key)", True)
except Exception as e:
    check("RFC 8414 + 9207 metadata validates", False, repr(e))

# CIMD client, loopback port ignored, S256, resource, iss
v, c = pkce()
r = authorize(CC, "http://localhost:53127/callback", c)
p = loc_params(r)
check("CIMD client + localhost:<random port> -> 302 with code", r[0] == 302 and "code" in p, r)
check("RFC 9207 iss on success redirect", p.get("iss") == ISSUER, p)
check("resource canonicalised and stored on code",
      CODES and next(iter(CODES.values()))["resource"] == "https://mcp.example.org/mcp")

r = authorize(CC, "http://127.0.0.1:9999/callback", c)
check("127.0.0.1:<port> also matches", r[0] == 302 and "code" in loc_params(r), r)
r = authorize(CC, "http://evil.example/callback", c)
check("non-declared redirect refused without redirecting", r[0] == 400, r)
r = authorize(CC, "http://localhost:53127/other", c)
check("loopback with a different path refused", r[0] == 400, r)
r = authorize(CC, "http://localhost:1/callback", None, method=None)
check("missing PKCE refused at /authorize", r[0] == 302 and loc_params(r).get("error") == "invalid_request", r)
check("error redirect also carries iss", loc_params(r).get("iss") == ISSUER, r)
r = authorize(CC, "http://localhost:1/callback", c, method="plain")
check("plain PKCE refused", r[0] == 302 and loc_params(r).get("error") == "invalid_request", r)
r = authorize(CC, "http://localhost:1/callback", c, resource="https://other.example/mcp")
check("unknown resource -> invalid_target redirect", r[0] == 302 and loc_params(r).get("error") == "invalid_target", r)

# token exchange
r = authorize(CC, "http://localhost:53127/callback", c)
code = loc_params(r)["code"]
bad = token({"grant_type": "authorization_code", "code": code, "client_id": CC,
             "redirect_uri": "http://localhost:53127/callback", "code_verifier": "x" * 50,
             "resource": "https://mcp.example.org/mcp"})
check("wrong code_verifier -> invalid_grant", bad[0] == 400 and bad[1]["error"] == "invalid_grant", bad)
r = authorize(CC, "http://localhost:53127/callback", c)
code = loc_params(r)["code"]
t = token({"grant_type": "authorization_code", "code": code, "client_id": CC,
           "redirect_uri": "http://localhost:53127/callback", "code_verifier": v,
           "resource": "https://mcp.example.org/mcp"})
check("code + PKCE -> access + refresh token", t[0] == 200 and "refresh_token" in t[1], t)
check("Cache-Control: no-store on token response", t[2].get("Cache-Control") == "no-store", t[2])
again = token({"grant_type": "authorization_code", "code": code, "client_id": CC,
               "redirect_uri": "http://localhost:53127/callback", "code_verifier": v})
check("code is single-use", again[0] == 400 and again[1]["error"] == "invalid_grant", again)

# refresh rotation + reuse detection
rt1 = t[1]["refresh_token"]
t2 = token({"grant_type": "refresh_token", "refresh_token": rt1, "client_id": CC})
check("refresh -> new access + new refresh token", t2[0] == 200 and t2[1].get("refresh_token") not in (None, rt1), t2)
reuse = token({"grant_type": "refresh_token", "refresh_token": rt1, "client_id": CC})
check("spent refresh token -> invalid_grant", reuse[0] == 400 and reuse[1]["error"] == "invalid_grant", reuse)
check("reuse revoked the whole grant (new tokens gone too)",
      t2[1]["access_token"] not in ACCESS and not REFRESH)

# revocation
v, c = pkce()
code = loc_params(authorize(CC, "http://localhost:5/callback", c))["code"]
t = token({"grant_type": "authorization_code", "code": code, "client_id": CC,
           "redirect_uri": "http://localhost:5/callback", "code_verifier": v})
rv = server.create_endpoint_response("revocation", ("POST", METADATA["revocation_endpoint"],
                                     {"token": t[1]["refresh_token"], "client_id": CC}, {}))
check("RFC 7009 revocation by public client", rv[0] == 200 and t[1]["access_token"] not in ACCESS, rv)

# DCR (Inspector-shaped)
reg = server.create_endpoint_response("client_registration", (
    "POST", METADATA["registration_endpoint"],
    {"client_name": "MCP Inspector", "redirect_uris": ["http://localhost:6274/oauth/callback"],
     "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
     "token_endpoint_auth_method": "none", "application_type": "native", "scope": ""},
    {"Content-Type": "application/json"}))
check("RFC 7591 DCR of a native public client", reg[0] == 201 and "client_id" in reg[1], reg)
if reg[0] == 201:
    check("DCR client issued no secret", not reg[1].get("client_secret"), reg[1])
    v, c = pkce()
    r = authorize(reg[1]["client_id"], "http://localhost:6274/oauth/callback", c, resource=None)
    check("DCR client authorizes; no resource + one RS -> default", r[0] == 302 and "code" in loc_params(r), r)

print(f"\n{sum(results)}/{len(results)} passed")
