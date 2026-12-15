"""Bounds on what unauthenticated requests can make the server do (R6, R7)."""

import datetime
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from girder.models.setting import Setting
from girder.models.token import Token

from girder_mcp_auth import cimd as cimd_module
from girder_mcp_auth import models
from girder_mcp_auth.models import McpClient, McpGrant
from girder_mcp_auth.ratelimit import _bucket, client_address
from girder_mcp_auth.settings import PluginSettings

from .conftest import CLI_CLIENT, CLI_REDIRECT, RESOURCE, WEB_CLIENT, Browser, token_request
from .test_registration import INSPECTOR, register

pytestmark = [pytest.mark.plugin('mcp_auth'), pytest.mark.usefixtures('enabled', 'cimd')]


def test_registration_rate_limit(server):
    Setting().set(PluginSettings.DCR_RATE_LIMIT, 2)
    assert register(server, INSPECTOR).status_int == 201
    assert register(server, INSPECTOR).status_int == 201
    resp = register(server, INSPECTOR)
    assert resp.status_int == 429
    assert resp.json['error'] == 'temporarily_unavailable'
    assert 0 < int(resp.headers['Retry-After']) <= 3600


@pytest.mark.parametrize(
    ('forwarded', 'proxies', 'expected'),
    [
        (None, 0, 'peer'),
        ('forged', 0, 'peer'),  # no proxy: the header is the client's own
        ('client', 1, 'client'),
        ('forged, client', 1, 'client'),  # the proxy appended what it saw; the rest is forgeable
        ('forged, client, proxy1', 2, 'client'),
        (None, 1, 'peer'),  # too few entries: misconfigured, and reported (test_proxy_problems)
    ],
)
def test_client_address(forwarded, proxies, expected):
    assert client_address(forwarded, 'peer', proxies) == expected


def test_ipv6_is_limited_per_64():
    assert _bucket('2001:db8::1') == _bucket('2001:db8::ffff:2') == '2001:db8::/64'
    assert _bucket('2001:db8:0:1::1') != _bucket('2001:db8::1')
    assert _bucket('192.0.2.7') == '192.0.2.7'


def test_a_forged_forwarded_address_does_not_escape_the_limit(server):
    Setting().set(PluginSettings.DCR_RATE_LIMIT, 1)

    def register_as(forged):
        return server.request(
            '/mcp_auth/register',
            method='POST',
            body=json.dumps(INSPECTOR),
            type='application/json',
            additionalHeaders=[('X-Forwarded-For', f'{forged}, 198.51.100.1')],
        )

    assert register_as('203.0.113.1').status_int == 201
    assert register_as('203.0.113.2').status_int == 429


def test_proxy_problems(server, admin):
    def problems(**headers):
        extra = [(k.replace('_', '-'), v) for k, v in headers.items()]
        return server.request('/mcp_auth/status', user=admin, additionalHeaders=extra).json[
            'problems'
        ]

    assert any('cannot tell clients apart' in p for p in problems())  # proxy sets no header
    assert not any('X-Forwarded-For' in p for p in problems(X_Forwarded_For='198.51.100.1'))
    Setting().set(PluginSettings.PROXY_COUNT, 0)
    assert any('see every client as the proxy' in p for p in problems(X_Forwarded_For='a'))
    assert not any('X-Forwarded-For' in p for p in problems())


def test_zero_turns_a_limit_off(server):
    Setting().set(PluginSettings.DCR_RATE_LIMIT, 0)
    for _ in range(3):
        assert register(server, INSPECTOR).status_int == 201


def test_sign_in_rate_limit(server, provider):
    Setting().set(PluginSettings.AUTHORIZE_RATE_LIMIT, 1)
    assert Browser(server).authorize().status_int == 302  # to the one provider
    resp = Browser(server).authorize()
    assert resp.status_int == 429
    assert 'Too many sign-ins' in resp.collapse_body().decode()


def test_token_and_revoke_never_fetch(server, monkeypatch):
    """A client_id URL is fetched only at /authorize, which every real client passes first."""
    fetched = []
    monkeypatch.setattr(cimd_module, 'fetch_document', fetched.append)
    unknown = 'https://unknown.example/oauth/metadata'
    resp = token_request(
        server,
        grant_type='authorization_code',
        code='nope',
        client_id=unknown,
        redirect_uri=CLI_REDIRECT,
        code_verifier='x' * 43,
    )
    assert resp.json['error'] == 'invalid_client'
    resp = server.request(
        '/mcp_auth/revoke', method='POST', params={'token': 'nope', 'client_id': unknown}
    )
    assert resp.json['error'] == 'invalid_client'
    assert fetched == []


def test_token_still_refreshes_a_cached_client(server, monkeypatch):
    """A known client's withdrawn metadata stops working at /token too, after the grace."""
    cimd_module.load_client(CLI_CLIENT)

    def gone(url):
        raise cimd_module.CimdError('HTTP 404')

    monkeypatch.setattr(cimd_module, 'fetch_document', gone)
    stale = (
        datetime.datetime.now(datetime.UTC) - cimd_module.STALE_GRACE - datetime.timedelta(hours=1)
    )
    McpClient().update({'clientId': CLI_CLIENT}, {'$set': {'refreshAt': stale}})
    resp = server.request(
        '/mcp_auth/revoke', method='POST', params={'token': 'nope', 'client_id': CLI_CLIENT}
    )
    assert resp.json['error'] == 'invalid_client'


def test_unused_cimd_clients_are_collected(server, user, cimd):
    """Fetched client_id URLs nobody connected do not pile up; a connected one stays."""
    cimd_docs = cimd  # the fixture serves these documents
    cimd_module.load_client(CLI_CLIENT)
    cimd_module.load_client(WEB_CLIENT)
    McpGrant().save(
        {'userId': user['_id'], 'clientId': WEB_CLIENT, 'resource': RESOURCE, 'scope': []}
    )
    now = datetime.datetime.now(datetime.UTC)
    McpClient().update({}, {'$set': {'refreshAt': now - datetime.timedelta(days=3)}})

    new = 'https://new.example/oauth/metadata'
    cimd_docs[new] = {**cimd_docs[CLI_CLIENT], 'client_id': new}
    cimd_module.load_client(new)
    assert McpClient().findOne({'clientId': CLI_CLIENT}) is None
    assert McpClient().findOne({'clientId': WEB_CLIENT}) is not None


def test_collection_spares_a_document_a_sign_in_may_still_use():
    """A document is served up to STALE_GRACE past its refresh time; it is collected only
    well after that, so a sign-in in progress cannot lose its client."""
    assert models.UNUSED_CIMD_AFTER_REFRESH >= cimd_module.STALE_GRACE + datetime.timedelta(
        hours=12
    )


def test_sign_in_csrf_token_lives_as_long_as_the_request(server, provider):
    resp = Browser(server).authorize()
    state = parse_qs(urlsplit(resp.headers['Location']).query)['state'][0]
    csrf = Token().load(state.split('.')[0], force=True, objectId=False)
    assert csrf['expires'] - csrf['created'] <= datetime.timedelta(minutes=15)
