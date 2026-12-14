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

from girder_mcp_auth.resource import GirderMCPServer, IntrospectionVerifier
from girder_mcp_auth.settings import PluginSettings

from .conftest import Browser, exchange

pytestmark = pytest.mark.plugin('mcp_auth')

SCOPES = ['core.user_info.read']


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
    Setting().set(PluginSettings.RESOURCE_SERVERS, [{'url': mcpUrl, 'name': 'Test MCP'}])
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


def call_whoami(url, token):
    async def call():
        http = httpx2.AsyncClient(headers={'Authorization': f'Bearer {token}'})
        async with Client(streamable_http_client(url, http_client=http)) as client:
            return await client.call_tool('whoami', {})

    return asyncio.run(call())


def test_does_not_import_girder():
    code = 'import sys, girder_mcp_auth.resource; sys.exit(1 if "girder" in sys.modules else 0)'
    assert subprocess.run([sys.executable, '-c', code], check=False).returncode == 0


def test_verifier(girder, user, make_mcp_token):
    origin, mcpUrl = girder
    token = make_mcp_token(user, scope=SCOPES, resource=mcpUrl)
    verifier = IntrospectionVerifier(origin, f'{origin}/api/v1')

    access = asyncio.run(verifier.verify_token(token['_id']))
    assert access.scopes == SCOPES
    assert access.resource == mcpUrl
    assert access.subject == str(user['_id'])
    assert asyncio.run(verifier.verify_token('nope')) is None

    # Cached: a revoked token keeps working for up to CACHE_SECONDS (D15).
    Token().remove(token)
    assert asyncio.run(verifier.verify_token(token['_id'])) == access
    fresh = IntrospectionVerifier(origin, f'{origin}/api/v1')
    assert asyncio.run(fresh.verify_token(token['_id'])) is None


def test_verifier_checks_the_issuer(girder, user, make_mcp_token):
    origin, mcpUrl = girder
    token = make_mcp_token(user, scope=SCOPES, resource=mcpUrl)
    impostor = IntrospectionVerifier('https://other.example.org', f'{origin}/api/v1')
    assert asyncio.run(impostor.verify_token(token['_id'])) is None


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
    result = call_whoami(mcp_server, token['_id'])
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
    ('token_args', 'status'),
    [
        (None, 401),  # no token
        ({'resource': 'https://other.example/mcp'}, 401),  # issued for another server (D10)
        ({'scope': ['core.data.read']}, 403),  # lacks a scope the server needs: step-up
    ],
)
def test_refusals(mcp_server, user, make_mcp_token, token_args, status):
    headers = {'Accept': 'application/json, text/event-stream'}
    if token_args is not None:
        token = make_mcp_token(user, **{'scope': SCOPES, 'resource': mcp_server, **token_args})
        headers['Authorization'] = f'Bearer {token["_id"]}'
    resp = httpx2.post(
        mcp_server, json={'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}, headers=headers
    )
    assert resp.status_code == status
    assert 'resource_metadata="' in resp.headers['WWW-Authenticate']


@pytest.mark.usefixtures('cimd')
def test_signed_in_through_the_flow(boundServer, mcp_server, user):
    """The token comes from the real authorization flow, not a fixture."""
    browser = Browser(boundServer, {'girderToken': Token().createToken(user)['_id']})
    redirect = browser.login_and_consent(user['login'], scope=' '.join(SCOPES), resource=mcp_server)
    tokens = exchange(boundServer, browser, redirect)
    assert tokens.status_int == 200, tokens.json
    assert call_whoami(mcp_server, tokens.json['access_token']).content[0].text == user['login']
