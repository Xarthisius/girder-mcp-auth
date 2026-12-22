"""P3: the resource library against a real Girder (bound to a port) and a real MCP server."""

import asyncio
import socket
import subprocess
import sys
import threading
import time

import httpx2
import pytest
import uvicorn
from girder.models.setting import Setting
from girder.models.token import Token
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.auth.middleware.auth_context import get_access_token

from girder_mcp_auth.resource import GirderMCPServer, IntrospectionVerifier, ScopeChallenge
from girder_mcp_auth.settings import PluginSettings

from .conftest import Browser, exchange

pytestmark = pytest.mark.plugin('mcp_auth')

SCOPES = ['core.user_info.read']
#: What the ``my_folders`` tool needs beyond SCOPES.
TOOL_SCOPES = ['core.data.read']
#: Another MCP server on the same Girder: its tokens are live, but not for ours (D10).
OTHER = 'https://other.example.org/mcp'


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@pytest.fixture
def girder(boundServer):
    """A Girder on a real port, issuing tokens for one MCP server; returns (origin, MCP URL)."""
    origin = f'http://127.0.0.1:{boundServer.boundPort}'
    mcpUrl = f'http://127.0.0.1:{free_port()}/mcp'
    Setting().set(PluginSettings.ISSUER, origin)
    Setting().set(
        PluginSettings.RESOURCE_SERVERS,
        [{'url': mcpUrl, 'name': 'Test MCP'}, {'url': OTHER, 'name': 'Other MCP'}],
    )
    Setting().set(PluginSettings.ENABLED, True)
    return origin, mcpUrl


@pytest.fixture
def mcp_server(girder):
    """The library's server, running on the MCP URL with one tool."""
    origin, mcpUrl = girder
    mcp = GirderMCPServer('Test', girder_url=origin, resource_url=mcpUrl, scopes=SCOPES)

    @mcp.tool()
    def whoami() -> str:
        return mcp.girder().get('user/me')['login']

    @mcp.tool(scopes=TOOL_SCOPES)
    def my_folders() -> int:
        return len(list(mcp.girder().listFolder(get_access_token().subject, 'user')))

    port = int(mcpUrl.rsplit(':', 1)[1].split('/')[0])
    server = uvicorn.Server(
        uvicorn.Config(mcp.streamable_http_app(), host='127.0.0.1', port=port, log_level='warning')
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    yield mcpUrl
    server.should_exit = True
    thread.join(5)


def call_tool(url, token, name='whoami'):
    async def call():
        http = httpx2.AsyncClient(headers={'Authorization': f'Bearer {token}'})
        async with Client(streamable_http_client(url, http_client=http)) as client:
            return await client.call_tool(name, {})

    return asyncio.run(call())


def post(url, message, token=None):
    """One JSON-RPC message, outside any session: refused before the SDK would ask for one."""
    headers = {'Accept': 'application/json, text/event-stream'}
    if token is not None:
        headers['Authorization'] = f'Bearer {token}'
    return httpx2.post(url, json={'jsonrpc': '2.0', 'id': 1, **message}, headers=headers)


def test_does_not_import_girder():
    code = 'import sys, girder_mcp_auth.resource; sys.exit(1 if "girder" in sys.modules else 0)'
    assert subprocess.run([sys.executable, '-c', code], check=False).returncode == 0


def test_verifier(girder, user, make_mcp_token):
    origin, mcpUrl = girder
    token = make_mcp_token(user, scope=SCOPES, resource=mcpUrl)
    verifier = IntrospectionVerifier(origin, f'{origin}/api/v1')

    async def check():  # one event loop: the verifier keeps its connections to Girder
        access = await verifier.verify_token(token['_id'])
        assert access.scopes == SCOPES
        assert access.resource == mcpUrl
        assert access.subject == str(user['_id'])
        assert await verifier.verify_token('nope') is None

        # Cached: a revoked token keeps working for up to CACHE_SECONDS (D15).
        Token().remove(token)
        assert await verifier.verify_token(token['_id']) == access
        fresh = IntrospectionVerifier(origin, f'{origin}/api/v1')
        assert await fresh.verify_token(token['_id']) is None

        # Answers are cached either way: with introspection now failing, neither token asks again.
        verifier.url = f'{origin}/api/v1/no-such-route'
        assert await verifier.verify_token(token['_id']) == access
        assert await verifier.verify_token('nope') is None

    asyncio.run(check())


def test_verifier_checks_the_issuer(girder, user, make_mcp_token):
    origin, mcpUrl = girder
    token = make_mcp_token(user, scope=SCOPES, resource=mcpUrl)
    impostor = IntrospectionVerifier('https://other.example.org', f'{origin}/api/v1')
    assert asyncio.run(impostor.verify_token(token['_id'])) is None


def test_verifier_request_refused(girder):
    """Girder refusing the request itself means the token is not a valid one: a 401, not a 500."""
    origin, _ = girder
    verifier = IntrospectionVerifier(origin, f'{origin}/api/v1')
    assert asyncio.run(verifier.verify_token('a' * 100_000)) is None


def test_verifier_outage_is_not_a_bad_token(girder, user, make_mcp_token):
    """Any other error (here a wrong api_url) raises, so clients keep their valid tokens."""
    origin, mcpUrl = girder
    token = make_mcp_token(user, scope=SCOPES, resource=mcpUrl)
    verifier = IntrospectionVerifier(origin, f'{origin}/api/v1/no-such-route')
    with pytest.raises(httpx2.HTTPStatusError):
        asyncio.run(verifier.verify_token(token['_id']))


@pytest.mark.parametrize('spelling', ['{origin}/', 'HTTP://{host}'])
def test_issuer_spellings(girder, user, make_mcp_token, spelling):
    """Any spelling of the Girder's origin names the plugin's canonical issuer (default ports and
    credentials: tests/test_uri.py)."""
    origin, mcpUrl = girder
    url = spelling.format(origin=origin, host=origin.split('://')[1])
    token = make_mcp_token(user, scope=SCOPES, resource=mcpUrl)
    mcp = GirderMCPServer('Test', girder_url=url, resource_url=mcpUrl, scopes=SCOPES)
    assert mcp.issuer == origin
    assert asyncio.run(mcp._token_verifier.verify_token(token['_id'])) is not None


def test_girder_under_a_path():
    mcp = GirderMCPServer(
        'Test',
        girder_url='https://Example.org/girder/',
        resource_url='https://mcp.example.org/mcp',
        scopes=SCOPES,
    )
    assert mcp.issuer == 'https://example.org'  # D17: the issuer is the bare origin
    assert mcp.api_url == 'https://Example.org/girder/api/v1'


def test_api_reached_apart_from_the_issuer(girder, user, make_mcp_token):
    """In a cluster the issuer is the public origin, while the API is reached in-cluster."""
    origin, mcpUrl = girder
    Setting().set(PluginSettings.ISSUER, 'https://girder.example.org')
    token = make_mcp_token(user, scope=SCOPES, resource=mcpUrl)
    mcp = GirderMCPServer(
        'Test',
        girder_url='https://girder.example.org',
        resource_url=mcpUrl,
        scopes=SCOPES,
        api_url=f'{origin}/api/v1',
    )
    assert asyncio.run(mcp._token_verifier.verify_token(token['_id'])).resource == mcpUrl


def test_tool_call_acts_as_the_user(mcp_server, user, make_mcp_token):
    token = make_mcp_token(user, scope=SCOPES, resource=mcp_server)
    result = call_tool(mcp_server, token['_id'])
    assert not result.is_error, result
    assert result.content[0].text == user['login']


def test_protected_resource_metadata(mcp_server, girder):
    origin, _ = girder
    base, path = mcp_server.rsplit('/', 1)
    meta = httpx2.get(f'{base}/.well-known/oauth-protected-resource/{path}').json()
    assert meta['resource'] == mcp_server
    assert meta['authorization_servers'] == [origin]  # exactly one: claude.ai reads only the first
    assert meta['scopes_supported'] == SCOPES


@pytest.mark.parametrize(
    ('token_args', 'status', 'scope'),
    [
        (None, 401, SCOPES),  # no token
        ({'resource': OTHER}, 401, SCOPES),  # live, but issued for another server (D10)
        # Lacks a scope the server needs: step-up, keeping the one it has.
        ({'scope': TOOL_SCOPES}, 403, SCOPES + TOOL_SCOPES),
    ],
)
def test_refusals(mcp_server, user, make_mcp_token, token_args, status, scope):
    token = None
    if token_args is not None:
        token = make_mcp_token(user, **{'scope': SCOPES, 'resource': mcp_server, **token_args})
        token = token['_id']
    resp = post(mcp_server, {'method': 'ping'}, token)
    assert resp.status_code == status
    challenge = resp.headers['WWW-Authenticate']
    assert 'resource_metadata="' in challenge
    assert f'scope="{" ".join(scope)}"' in challenge  # what the client must ask for (step-up)


def test_tool_scopes(mcp_server, user, make_mcp_token):
    """A tool needing more than the server's scopes: only calling it asks for them."""
    token = make_mcp_token(user, scope=SCOPES, resource=mcp_server)['_id']
    assert call_tool(mcp_server, token).content[0].text == user['login']
    resp = post(mcp_server, {'method': 'tools/call', 'params': {'name': 'my_folders'}}, token)
    assert resp.status_code == 403
    challenge = resp.headers['WWW-Authenticate']
    assert 'error="insufficient_scope"' in challenge
    assert f'scope="{" ".join(SCOPES + TOOL_SCOPES)}"' in challenge
    assert 'resource_metadata="' in challenge

    token = make_mcp_token(user, scope=SCOPES + TOOL_SCOPES, resource=mcp_server)['_id']
    result = call_tool(mcp_server, token, 'my_folders')
    assert not result.is_error, result
    assert result.content[0].text == '2'  # Public and Private


@pytest.mark.parametrize(
    'body', [b'not json', b'[]', b'{"method": "tools/call", "params": {"name": ["x"]}}']
)
def test_tool_scopes_malformed_request(mcp_server, user, make_mcp_token, body):
    """Not a tools/call the check can read: the SDK refuses it, as it would without the check."""
    token = make_mcp_token(user, scope=SCOPES, resource=mcp_server)['_id']
    headers = {
        'Authorization': f'Bearer {token}',
        'Accept': 'application/json, text/event-stream',
        'Content-Type': 'application/json',
    }
    assert httpx2.post(mcp_server, content=body, headers=headers).status_code == 400


@pytest.mark.parametrize(
    ('challenge', 'expected'),
    [
        (b'Bearer error="invalid_token"', b'Bearer error="invalid_token", scope="a b"'),
        # The SDK's own (mcp 2.4+), replaced.
        (
            b'Bearer error="insufficient_scope", scope="c"',
            b'Bearer error="insufficient_scope", scope="a b"',
        ),
        (b'Basic realm="x"', b'Basic realm="x"'),  # not a Bearer challenge
    ],
)
def test_scope_challenge(challenge, expected):
    async def app(scope, receive, send):
        await send(
            {
                'type': 'http.response.start',
                'status': 401,
                'headers': [(b'www-authenticate', challenge)],
            }
        )

    sent = []

    async def send(message):
        sent.append(message)

    asyncio.run(ScopeChallenge(app, ['a', 'b'], {}, None)({'type': 'http'}, None, send))
    assert sent[0]['headers'] == [(b'www-authenticate', expected)]


@pytest.mark.parametrize('token', ['tök'.encode('latin-1'), b' abc'])
def test_malformed_token_is_a_401(mcp_server, token):
    headers = {'Authorization': b'Bearer ' + token, 'Accept': 'application/json'}
    resp = httpx2.post(
        mcp_server, json={'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}, headers=headers
    )
    assert resp.status_code == 401


@pytest.mark.usefixtures('cimd')
def test_signed_in_through_the_flow(boundServer, mcp_server, user):
    """The token comes from the real authorization flow, not a fixture."""
    browser = Browser(boundServer, {'girderToken': Token().createToken(user)['_id']})
    redirect = browser.login_and_consent(user['login'], scope=' '.join(SCOPES), resource=mcp_server)
    tokens = exchange(boundServer, browser, redirect)
    assert tokens.status_int == 200, tokens.json
    assert call_tool(mcp_server, tokens.json['access_token']).content[0].text == user['login']
