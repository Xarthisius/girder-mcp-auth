import base64
import datetime
import hashlib
import re
import secrets
from urllib.parse import parse_qs, urlsplit

import cherrypy
import pytest

# pytest-girder hands back CherryPy responses; give them the integer status tests compare.
cherrypy._cprequest.Response.status_int = property(lambda r: int(r.output_status.split()[0]))

ISSUER = 'https://girder.example.org'
API = f'{ISSUER}/api/v1/mcp_auth'
RESOURCE = 'https://mcp.example.org/mcp'

#: A CLI client (Claude Code's shape) and a hosted one (claude.ai's shape).
CLI_CLIENT = 'https://cli.example/oauth/metadata'
CLI_REDIRECT = 'http://localhost:53127/callback'
WEB_CLIENT = 'https://web.example/oauth/metadata'
WEB_REDIRECT = 'https://web.example/api/callback'
CIMD_DOCS = {
    CLI_CLIENT: {
        'client_id': CLI_CLIENT,
        'client_name': 'Example CLI',
        'redirect_uris': ['http://localhost/callback', 'http://127.0.0.1/callback'],
        'grant_types': ['authorization_code', 'refresh_token'],
        'token_endpoint_auth_method': 'none',
    },
    WEB_CLIENT: {
        'client_id': WEB_CLIENT,
        'client_name': 'Example Web',
        'redirect_uris': [WEB_REDIRECT],
        'token_endpoint_auth_method': 'none',
    },
}


def utcnow():
    return datetime.datetime.now(datetime.UTC)


@pytest.fixture
def enabled(server):
    from girder.models.setting import Setting

    from girder_mcp_auth.settings import PluginSettings

    Setting().set(PluginSettings.ISSUER, ISSUER)
    Setting().set(PluginSettings.RESOURCE_SERVERS, [{'url': RESOURCE, 'name': 'Example MCP'}])
    Setting().set(PluginSettings.ENABLED, True)
    yield server


@pytest.fixture
def make_mcp_token():
    """A Girder token shaped like the ones the token endpoint issues (mcp-auth D2)."""
    from girder.models.token import Token

    def make(user, scope=('core.data.read',), hours=1.0, resource=RESOURCE):
        token = Token().createToken(user, days=hours / 24, scope=list(scope))
        token['mcp'] = {'clientId': CLI_CLIENT, 'resource': resource, 'grantId': 'g1'}
        return Token().save(token)

    return make


@pytest.fixture
def cimd(monkeypatch):
    """Serve CIMD_DOCS instead of fetching; returns the dict so tests can change it."""
    from girder_mcp_auth import cimd

    docs = dict(CIMD_DOCS)

    def fetch(url):
        if url not in docs:
            raise cimd.CimdError('HTTP 404')
        return docs[url]

    monkeypatch.setattr(cimd, 'fetch_document', fetch)
    return docs


@pytest.fixture
def provider(server):
    """A fake OAuth provider whose login is the user named by the ``code``."""
    from girder.models.setting import Setting
    from girder.models.user import User
    from girder_oauth import providers
    from girder_oauth.providers.base import ProviderBase
    from girder_oauth.settings import PluginSettings as OAuthSettings

    class Fake(ProviderBase):
        def getClientIdSetting(self):
            return 'fake-client'

        def getClientSecretSetting(self):
            return 'fake-secret'

        @classmethod
        def getUrl(cls, state):
            return 'https://idp.example/authorize?state=' + state

        def getToken(self, code):
            return {'access_token': code}

        def getUser(self, token):
            return User().findOne({'login': token['access_token']})

    providers.addProvider(Fake)
    Setting().set(OAuthSettings.PROVIDERS_ENABLED, ['fake'])
    yield Fake
    providers.idMap.pop('fake', None)


def pkce():
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b'=').decode()


def query(resp):
    return {k: v[0] for k, v in parse_qs(urlsplit(resp.headers['Location']).query).items()}


def body(resp):
    from pytest_girder.utils import getResponseBody

    return getResponseBody(resp)


class Browser:
    """Drives the authorization flow against the test server, keeping cookies like a browser."""

    def __init__(self, server, cookies=None):
        self.server = server
        self.cookies = dict(cookies or {})

    def get(self, path, params=None, method='GET'):
        cookie = '; '.join(f'{k}={v}' for k, v in self.cookies.items()) or None
        resp = self.server.request(
            path, method=method, params=params, cookie=cookie, isJson=False, exception=True
        )
        for name, morsel in resp.cookie.items():
            if morsel['max-age'] == '0':
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = morsel.value
        return resp

    def authorize(self, client=CLI_CLIENT, redirect=CLI_REDIRECT, **overrides):
        self.verifier, challenge = pkce()
        params = {
            'response_type': 'code',
            'client_id': client,
            'redirect_uri': redirect,
            'state': 'xyz',
            'scope': 'core.data.read',
            'code_challenge': challenge,
            'code_challenge_method': 'S256',
            'resource': RESOURCE,
        }
        params.update(overrides)
        return self.get('/mcp_auth/authorize', {k: v for k, v in params.items() if v is not None})

    def provider_callback(self, providerUrl, login):
        state = parse_qs(urlsplit(providerUrl).query)['state'][0]
        return self.get('/oauth/fake/callback', {'state': state, 'code': login})

    def follow(self, resp):
        assert resp.status_int in (302, 303), resp.status
        return self.get(urlsplit(resp.headers['Location']).path.replace('/api/v1', '', 1))

    def consent(self, page, decision='allow'):
        csrf = re.search(r'name="csrf" value="([^"]+)"', body(page)).group(1)
        action = re.search(r'action="([^"]+)"', body(page)).group(1)
        path = urlsplit(action).path.replace('/api/v1', '', 1)
        return self.get(path, {'csrf': csrf, 'decision': decision}, method='POST')

    def sign_in(self, login, **authorize):
        """Authorize and sign in (at the provider, unless a session does it); return what the
        consent URL answers."""
        resp = self.authorize(**authorize)
        if resp.headers.get('Location', '').startswith('https://idp.example/'):
            resp = self.follow(self.provider_callback(resp.headers['Location'], login))
        return self.follow(resp)

    def login_and_consent(self, login, **authorize):
        """Run the whole browser part; return the redirect to the client."""
        page = self.sign_in(login, **authorize)
        if page.status_int == 302:  # remembered grant: no page
            return page
        assert page.status_int == 200, body(page)
        return self.consent(page)


def latest_request_id():
    """The newest pending authorization request."""
    from girder_mcp_auth.models import McpAuthRequest

    return McpAuthRequest().findOne(sort=[('created', -1)])['_id']


def token_request(server, **form):
    return server.request('/mcp_auth/token', method='POST', params=form)


def exchange(server, browser, redirect_resp, client=CLI_CLIENT, redirect=CLI_REDIRECT, **extra):
    code = query(redirect_resp)['code']
    return token_request(
        server,
        grant_type='authorization_code',
        code=code,
        client_id=client,
        redirect_uri=redirect,
        code_verifier=browser.verifier,
        **extra,
    )
