"""Make an MCP server a resource server for a Girder running the ``mcp_auth`` plugin.

Needs the ``resource`` extra. Must not import Girder: MCP servers run as separate services
(mcp-auth D11). The ``mcp`` SDK does most of the work — protected-resource metadata (RFC 9728),
``401``/``403`` with ``WWW-Authenticate``, expiry and audience checks; this module supplies the
token verifier, the ``scope`` those challenges lack, and a Girder client acting as the caller.
"""

import hashlib
import json
import logging
import re

import httpx2
from cachetools import TTLCache
from girder_client import GirderClient
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser, RequireAuthMiddleware
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.routes import build_resource_metadata_url
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from starlette.middleware import Middleware

from .uri import canonical_origin

logger = logging.getLogger(__name__)

#: Seconds an introspection answer is reused, so not every tool call is a Girder round
#: trip. The trade: a revoked token keeps working here this long (mcp-auth D15).
CACHE_SECONDS = 60

#: HTTP statuses that refuse the introspection request for its size, so the token is not a valid
#: one: Content Too Large, Request Header Fields Too Large. Anything else may be a misconfigured
#: proxy, which must not make valid tokens look invalid.
REJECTED_REQUEST = {413, 431}


class IntrospectionVerifier:
    """Checks a bearer token with the plugin's self-introspection endpoint (mcp-auth D15).

    The SDK then checks expiry and, with ``validate_token_resource``, that the token was issued
    for this server.
    """

    def __init__(self, issuer, api_url):
        self.issuer = issuer
        self.url = f'{api_url}/mcp_auth/introspect'
        # One client, so introspection reuses its connections to Girder.
        self._client = httpx2.AsyncClient()
        self._valid = TTLCache(maxsize=10_000, ttl=CACHE_SECONDS)
        # Invalid tokens too, so a client retrying one is not a Girder round trip each time. Kept
        # apart, so a flood of bad tokens cannot evict the valid ones.
        self._invalid = TTLCache(maxsize=10_000, ttl=CACHE_SECONDS)

    async def verify_token(self, token):
        # Girder tokens are ASCII letters and digits; anything else is not one, and may not even
        # fit in a header (a space or a non-ASCII character).
        if not (token.isascii() and token.isalnum()):
            return None
        key = hashlib.sha256(token.encode()).hexdigest()
        if self._invalid.get(key):
            return None
        if access := self._valid.get(key):
            return access
        if access := await self._introspect(token):
            self._valid[key] = access
        else:
            self._invalid[key] = True
        return access

    async def _introspect(self, token):
        # Girder reads tokens from Girder-Token, never Authorization (mcp-auth D9).
        resp = await self._client.get(self.url, headers={'Girder-Token': token})
        if resp.status_code in REJECTED_REQUEST:
            # Girder (or a proxy) refused the request itself, e.g. a token too long for a header.
            logger.warning(
                'Introspection answered HTTP %d; treating the token as invalid', resp.status_code
            )
            return None
        # Anything else (Girder down or failing, rate limited, a wrong api_url) is an outage, not a
        # bad token: let it show as one, so clients do not throw away valid tokens and sign users
        # in again.
        resp.raise_for_status()
        info = resp.json()
        if not info['active'] or info['iss'] != self.issuer:
            return None
        return AccessToken(
            token=token,
            client_id=info['client_id'],
            scopes=info['scope'].split(),
            expires_at=info['exp'],
            resource=info['aud'],
            subject=info['sub'],
            claims={'iss': info['iss']},
        )


class ScopeChallenge:
    """ASGI middleware for scopes: answers a call to a tool whose scopes the token lacks
    ``403 insufficient_scope``, and names scopes in each ``401``/``403`` challenge, as the MCP
    spec asks; the SDK checks only the server's scopes, and names too few. A client steps up a token
    only when the ``403`` names the scopes (the MCP Inspector; checked in P4).

    The scopes named are the token's own plus those the request needs, so a client asking for
    exactly these (the Inspector does) keeps what it has.
    """

    def __init__(self, app, scopes, tool_scopes, resource_metadata_url):
        self.app = app
        self.scopes = scopes
        #: The server's dict, so tools added later count too.
        self.tool_scopes = tool_scopes
        self.resource_metadata_url = resource_metadata_url

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        user = scope.get('user')
        authenticated = isinstance(user, AuthenticatedUser)
        granted = list(user.scopes) if authenticated else []
        needed = list(self.scopes)
        app = self.app
        if authenticated and self.tool_scopes and scope['method'] == 'POST':
            # Read the JSON-RPC message for the tool it calls, then hand it on unread.
            messages = await _read_request(receive)
            toolScopes = self.tool_scopes.get(_called_tool(messages), [])
            needed += [s for s in toolScopes if s not in needed]
            # The SDK's own check, with this tool's scopes added.
            app = RequireAuthMiddleware(app, needed, self.resource_metadata_url)
            receive = _replay(messages, receive)
        param = f', scope="{" ".join(needed + [s for s in granted if s not in needed])}"'.encode()

        async def send_with_scopes(message):
            if message['type'] == 'http.response.start' and message['status'] in (401, 403):
                message['headers'] = [
                    (key, self._with_scopes(value, param) if key == b'www-authenticate' else value)
                    for key, value in message.get('headers', [])
                ]
            await send(message)

        await app(scope, receive, send_with_scopes)

    @staticmethod
    def _with_scopes(value, param):
        # The SDK (2.4+) names only the scopes it requires on a 403; ours replace them.
        if not value.startswith(b'Bearer '):
            return value
        return re.sub(rb', scope="[^"]*"', b'', value) + param


async def _read_request(receive):
    """The ASGI messages of a request's body, up to its last part."""
    messages = []
    while True:
        message = await receive()
        messages.append(message)
        if message['type'] != 'http.request' or not message.get('more_body'):
            return messages


def _replay(messages, receive):
    async def replay():
        return messages.pop(0) if messages else await receive()

    return replay


def _called_tool(messages):
    """The name of the tool a ``tools/call`` request calls, else None (the SDK refuses what is
    not valid JSON-RPC)."""
    try:
        message = json.loads(b''.join(m.get('body', b'') for m in messages))
        name = message['params']['name'] if message['method'] == 'tools/call' else None
    except (ValueError, TypeError, KeyError):
        return None
    return name if isinstance(name, str) else None


class GirderMCPServer(MCPServer):
    """An ``MCPServer`` whose callers are users of one Girder.

    :param girder_url: the Girder's URL, with the path it is served under if any. Its origin is
        the issuer (mcp-auth D17), compared in canonical form; its API is ``{girder_url}/api/v1``.
    :param resource_url: this MCP endpoint's URL exactly as users enter it; it must be one of the
        Girder's ``mcp_auth.resource_servers``.
    :param scopes: the scopes every tool needs. Clients request them at sign-in, and a token
        missing one is answered ``403 insufficient_scope``. A tool needing more names them in
        ``@server.tool(scopes=[...])``: users are asked for those when a client first calls it.
    :param api_url: where this server reaches Girder's API, when not ``{girder_url}/api/v1`` —
        for example in-cluster (``http://girder:8080/api/v1``), skipping the public proxy.
    """

    def __init__(self, name, *, girder_url, resource_url, scopes, api_url=None, **kwargs):
        self.issuer = canonical_origin(girder_url)
        self.scopes = list(scopes)
        #: Each tool's scopes beyond ``scopes``, by tool name.
        self.tool_scopes = {}
        self.api_url = (api_url or f'{girder_url.rstrip("/")}/api/v1').rstrip('/')
        super().__init__(
            name,
            token_verifier=IntrospectionVerifier(self.issuer, self.api_url),
            auth=AuthSettings(
                # Exactly the plugin's issuer: clients compare the two as strings (RFC 8414).
                issuer_url=self.issuer,
                resource_server_url=resource_url,
                required_scopes=self.scopes,
                validate_token_resource=True,
            ),
            **kwargs,
        )

    def tool(self, name=None, *, scopes=(), **kwargs):
        """``MCPServer.tool``, with ``scopes`` this tool needs beyond the server's: a client
        calling it with a token that lacks them is answered ``403 insufficient_scope``, and asks
        the user for them."""
        register = super().tool(name, **kwargs)

        def decorator(fn):
            register(fn)
            if scopes:
                self.tool_scopes[name or fn.__name__] = list(scopes)
            return fn

        return decorator

    def streamable_http_app(self, **kwargs):
        app = super().streamable_http_app(**kwargs)
        # Last, so innermost: after the SDK's middleware has checked the token, and around the
        # endpoint that answers 401 and 403. add_middleware would put it first.
        app.user_middleware.append(
            Middleware(
                ScopeChallenge,
                scopes=self.scopes,
                tool_scopes=self.tool_scopes,
                resource_metadata_url=build_resource_metadata_url(
                    self.settings.auth.resource_server_url
                ),
            )
        )
        return app

    def girder(self):
        """A Girder client acting as the caller of the current tool, with only their token's
        scopes (mcp-auth D3, D10).

        Each request opens its own connection; a tool making many can wrap them in
        ``with client.session():`` to reuse one.
        """
        client = GirderClient(apiUrl=self.api_url)
        client.setToken(get_access_token().token)
        return client
