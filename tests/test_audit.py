"""P6: security events reach Girder's audit log; secrets do not."""

import logging

import pytest
from girder import auditLogger
from girder.models.setting import Setting
from girder.models.user import User

from girder_mcp_auth.models import McpClient
from girder_mcp_auth.ratelimit import SECRET_PARAMS
from girder_mcp_auth.server import Client
from girder_mcp_auth.settings import PluginSettings

from .conftest import CLI_CLIENT, RESOURCE, Browser
from .test_flow import issue_tokens, refresh
from .test_registration import INSPECTOR, register

pytestmark = [pytest.mark.plugin('mcp_auth'), pytest.mark.usefixtures('enabled', 'cimd')]


@pytest.fixture
def audited():
    """Every audit record logged during the test, as ``(type, details)``."""
    records = []

    class Collect(logging.Handler):
        def emit(self, record):
            records.append((record.msg, record.details))

    handler = Collect()
    auditLogger.addHandler(handler)
    yield records
    auditLogger.removeHandler(handler)


def events(records, name):
    return [details for msg, details in records if msg == f'mcp_auth.{name}']


def test_consent_and_disconnect(server, user, admin, provider, audited):
    issue_tokens(server, user)
    [consent] = events(audited, 'consent')
    assert consent['userId'] == user['_id']
    assert consent['clientId'] == CLI_CLIENT
    assert consent['resource'] == RESOURCE
    assert consent['scope'] == ['core.data.read']
    assert consent['remembered'] is False
    assert consent['clientAddress']

    grantId = server.request('/mcp_auth/grants', user=user).json[0]['_id']
    server.request(f'/mcp_auth/grants/{grantId}', method='DELETE', user=admin)
    [disconnect] = events(audited, 'grant_disconnect')
    assert disconnect['userId'] == user['_id']  # whose grant; the record's own user is the admin
    assert str(disconnect['grantId']) == grantId


def test_revocation(server, user, provider, audited):
    tokens = issue_tokens(server, user)
    revoke = {'token': tokens['refresh_token'], 'client_id': CLI_CLIENT}
    server.request('/mcp_auth/revoke', method='POST', params=revoke)
    [event] = events(audited, 'token_revoke')
    assert event['userId'] == user['_id']
    assert event['chainId'] is not None


def test_refresh_reuse_and_refusal(server, user, provider, audited):
    tokens = issue_tokens(server, user)
    refresh(server, tokens['refresh_token'])
    refresh(server, tokens['refresh_token'])
    [reuse] = events(audited, 'refresh_reuse')
    assert reuse['userId'] == user['_id']

    tokens = issue_tokens(server, user)
    user['status'] = 'disabled'
    User().save(user)
    refresh(server, tokens['refresh_token'])
    [refused] = events(audited, 'refresh_refused')
    assert refused['userId'] == user['_id']
    assert refused['reason']


def test_registration_and_rate_limit(server, audited):
    Setting().set(PluginSettings.DCR_RATE_LIMIT, 1)
    clientId = register(server, INSPECTOR).json['client_id']
    [registered] = events(audited, 'client_register')
    assert registered['clientId'] == clientId
    assert registered['clientName'] == 'MCP Inspector'
    assert registered['redirectUriCount'] == 1
    for _ in range(3):
        assert register(server, INSPECTOR).status_int == 429
    # Once per client and window, however many requests are refused.
    assert events(audited, 'rate_limit') == [
        {'endpoint': 'register', 'limit': 1, 'clientAddress': registered['clientAddress']}
    ]


def test_failed_consent_is_not_logged(server, user, provider, audited, monkeypatch):
    from girder_mcp_auth import rest

    def broken(*args, **kwargs):
        raise RuntimeError('boom')

    monkeypatch.setattr(rest.SERVER, 'create_authorization_response', broken)
    browser = Browser(server)
    page = browser.sign_in(user['login'])
    assert browser.consent(page).status_int == 500
    assert events(audited, 'consent') == []


def requests_logged(records, endpoint):
    return [
        d for msg, d in records if msg == 'rest.request' and d['route'] == ('mcp_auth', endpoint)
    ]


@pytest.mark.parametrize('name', ['x' * 101, '  '])
def test_registration_keeps_only_a_short_name(server, user, audited, name):
    clientId = register(server, {**INSPECTOR, 'client_name': name}).json['client_id']
    [registered] = events(audited, 'client_register')
    assert registered['clientName'] is None
    # Nor does it reach the client document, the grant or the pages.
    assert Client(McpClient().findOne({'clientId': clientId})).name == clientId


@pytest.mark.parametrize('name', [{'nested': 'object'}, 7])
def test_registration_refuses_a_name_that_is_not_a_string(server, audited, name):
    resp = register(server, {**INSPECTOR, 'client_name': name})
    assert resp.json['error'] == 'invalid_client_metadata'
    assert events(audited, 'client_register') == []


def test_secrets_are_masked_in_the_request_log(server, user, provider, audited):
    """The audit_logs plugin stores each request's parameters, unredacted (Girder 5.0.27)."""
    tokens = issue_tokens(server, user)
    refresh(server, tokens['refresh_token'])
    refresh(server, 'guessed')  # a failed attempt keeps its record
    server.request(
        '/mcp_auth/revoke',
        method='POST',
        params={'token': tokens['access_token'], 'client_id': CLI_CLIENT},
    )
    logged = requests_logged(audited, 'token') + requests_logged(audited, 'revoke')
    assert len(logged) == 4  # code exchange, two refreshes, revocation
    assert [d['status'] for d in logged[1:3]] == [200, 400]
    for details in logged:
        params = details['params']
        assert all(params[k] == '***' for k in SECRET_PARAMS if k in params)
        assert params['client_id'] == CLI_CLIENT
    assert tokens['refresh_token'] not in str(audited)


def test_introspection_is_not_logged(server, user, make_mcp_token, audited):
    token = make_mcp_token(user)
    assert server.request('/mcp_auth/introspect', token=token['_id']).json['active'] is True
    assert requests_logged(audited, 'introspect') == []
    assert server.request('/mcp_auth/grants', user=user).status_int == 200
    assert requests_logged(audited, 'grants')  # the other endpoints still are


def test_refused_repeated_parameter_is_masked(server, user, provider, audited):
    """Girder refuses a repeated parameter before our handler runs, and logs the request."""
    tokens = issue_tokens(server, user)
    resp = server.request(
        '/mcp_auth/token',
        method='POST',
        body=f'grant_type=refresh_token&refresh_token={tokens["refresh_token"]}'
        '&client_id=x&client_id=x',
        type='application/x-www-form-urlencoded',
    )
    assert resp.status_int == 400
    [details] = requests_logged(audited, 'token')[-1:]
    assert details['params']['refresh_token'] == '***'
    assert tokens['refresh_token'] not in str(audited)
