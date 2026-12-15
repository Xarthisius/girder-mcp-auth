"""Bounds on what unauthenticated requests can make the server do (R6, R7)."""

import datetime
from urllib.parse import parse_qs, urlsplit

import pytest
from girder.models.setting import Setting
from girder.models.token import Token

from girder_mcp_auth import cimd
from girder_mcp_auth.models import McpClient, McpGrant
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
    monkeypatch.setattr(cimd, 'fetch_document', fetched.append)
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


def test_unused_cimd_clients_are_collected(server, user, cimd):
    """Fetched client_id URLs nobody connected do not pile up; a connected one stays."""
    cimd_docs = cimd
    from girder_mcp_auth import cimd as module

    module.load_client(CLI_CLIENT)
    module.load_client(WEB_CLIENT)
    McpGrant().save(
        {'userId': user['_id'], 'clientId': WEB_CLIENT, 'resource': RESOURCE, 'scope': []}
    )
    stale = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=2)
    McpClient().update({}, {'$set': {'refreshAt': stale}})

    new = 'https://new.example/oauth/metadata'
    cimd_docs[new] = {**cimd_docs[CLI_CLIENT], 'client_id': new}
    module.load_client(new)
    assert McpClient().findOne({'clientId': CLI_CLIENT}) is None
    assert McpClient().findOne({'clientId': WEB_CLIENT}) is not None


def test_sign_in_csrf_token_lives_as_long_as_the_request(server, provider):
    resp = Browser(server).authorize()
    state = parse_qs(urlsplit(resp.headers['Location']).query)['state'][0]
    csrf = Token().load(state.split('.')[0], force=True, objectId=False)
    assert csrf['expires'] - csrf['created'] <= datetime.timedelta(minutes=15)
