"""P6: security events reach Girder's audit log; secrets do not."""

import logging

import pytest
from girder import auditLogger
from girder.models.setting import Setting
from girder.models.user import User

from girder_mcp_auth.settings import PluginSettings

from .conftest import CLI_CLIENT, RESOURCE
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
    for _ in range(3):
        assert register(server, INSPECTOR).status_int == 429
    # Once per client and window, however many requests are refused.
    assert events(audited, 'rate_limit') == [
        {'endpoint': 'register', 'limit': 1, 'clientAddress': registered['clientAddress']}
    ]


def test_secrets_stay_out_of_the_request_log(server, user, provider, audited):
    """The audit_logs plugin stores each request's parameters, unredacted (Girder 5.0.27)."""
    tokens = issue_tokens(server, user)
    refresh(server, tokens['refresh_token'])
    server.request(
        '/mcp_auth/revoke',
        method='POST',
        params={'token': tokens['access_token'], 'client_id': CLI_CLIENT},
    )
    logged = str([details for msg, details in audited if msg == 'rest.request'])
    assert "'token'" not in logged and "'revoke'" not in logged
    assert tokens['refresh_token'] not in logged
