import datetime
import json

import pytest
from girder.models.setting import Setting
from girder.models.token import Token

from girder_mcp_auth.settings import PluginSettings

from .conftest import RESOURCE, Browser, body, exchange, query, utcnow

pytestmark = [pytest.mark.plugin('mcp_auth'), pytest.mark.usefixtures('enabled')]

INSPECTOR = {
    'client_name': 'MCP Inspector',
    'redirect_uris': ['http://localhost:6274/oauth/callback'],
    'grant_types': ['authorization_code', 'refresh_token'],
    'response_types': ['code'],
    'token_endpoint_auth_method': 'none',
    'application_type': 'native',
    'scope': '',
}


def register(server, metadata):
    return server.request(
        '/mcp_auth/register', method='POST', body=json.dumps(metadata), type='application/json'
    )


def test_register_and_sign_in(server, user):
    resp = register(server, INSPECTOR)
    assert resp.status_int == 201, resp.json
    clientId = resp.json['client_id']
    assert 'client_secret' not in resp.json  # not even null: the TS SDK rejects that
    assert 'client_secret_expires_at' not in resp.json

    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    page = browser.follow(
        browser.authorize(
            client=clientId, redirect='http://localhost:6274/oauth/callback', resource=None
        )
    )
    assert 'MCP Inspector</strong> <span class="tag"' in body(page)  # R4: nothing vouches for it

    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    # One registered resource server: omitting resource is allowed (D18).
    redirect = browser.login_and_consent(
        user['login'],
        client=clientId,
        redirect='http://localhost:6274/oauth/callback',
        resource=None,
    )
    assert 'code' in query(redirect)
    tokens = exchange(
        server, browser, redirect, client=clientId, redirect='http://localhost:6274/oauth/callback'
    )
    assert tokens.status_int == 200


@pytest.mark.parametrize(
    'change',
    [
        {'redirect_uris': ['http://example.org/cb']},
        {'redirect_uris': []},
        {'token_endpoint_auth_method': 'client_secret_basic'},
        {'grant_types': ['client_credentials']},
    ],
)
def test_register_rejects(server, change):
    resp = register(server, {**INSPECTOR, **change})
    assert resp.status_int == 400, resp.json
    assert resp.json['error'] in ('invalid_redirect_uri', 'invalid_client_metadata')


def test_register_off(server):
    Setting().set(PluginSettings.DCR_ENABLED, False)
    assert register(server, INSPECTOR).status_int == 404


def test_register_cap(server):
    Setting().set(PluginSettings.DCR_MAX_CLIENTS, 1)
    assert register(server, INSPECTOR).status_int == 201
    assert register(server, INSPECTOR).status_int == 503


def test_unused_clients_are_collected(server, user):
    """Anonymous registrations cannot close DCR for good by filling the cap (D13)."""
    from girder_mcp_auth.models import McpClient, McpGrant

    Setting().set(PluginSettings.DCR_MAX_CLIENTS, 2)
    unused = register(server, INSPECTOR).json['client_id']
    used = register(server, INSPECTOR).json['client_id']
    McpGrant().save({'userId': user['_id'], 'clientId': used, 'resource': RESOURCE, 'scope': []})
    assert register(server, INSPECTOR).status_int == 503

    # A day later, the client that never got a grant is gone and registration reopens.
    McpClient().update({}, {'$set': {'created': utcnow() - datetime.timedelta(days=2)}})
    assert register(server, INSPECTOR).status_int == 201
    assert McpClient().findOne({'clientId': unused}) is None
    assert McpClient().findOne({'clientId': used}) is not None
