"""mcp-auth D25: a deployment can admit only clients from the hosts it lists."""

import pytest
from girder.exceptions import ValidationException
from girder.models.setting import Setting
from girder.models.token import Token

from girder_mcp_auth import cimd as cimd_module
from girder_mcp_auth.metadata import build_metadata
from girder_mcp_auth.models import McpGrant
from girder_mcp_auth.settings import PluginSettings, client_allowed

from .conftest import CLI_CLIENT, ISSUER, Browser, body
from .test_flow import issue_tokens, refresh
from .test_registration import INSPECTOR, register

pytestmark = [pytest.mark.plugin('mcp_auth'), pytest.mark.usefixtures('enabled', 'cimd')]


def allow(*hosts):
    Setting().set(PluginSettings.CLIENT_HOSTS, list(hosts))


def test_hosts_are_stored_lowercase_once(server):
    allow(' Claude.AI ', '*.Example.org', 'claude.ai')
    assert Setting().get(PluginSettings.CLIENT_HOSTS) == ['claude.ai', '*.example.org']


@pytest.mark.parametrize(
    'bad', ['', 'https://claude.ai', 'claude.ai/x', 'claude.ai:443', '*', '*.']
)
def test_only_host_names(server, bad):
    with pytest.raises(ValidationException):
        allow(bad)


def test_matching(server):
    assert client_allowed(CLI_CLIENT)  # no list: any client
    allow('cli.example', '*.labs.example')
    assert client_allowed('https://cli.example/oauth/metadata')
    assert not client_allowed('https://sub.cli.example/oauth/metadata')  # exact means exact
    assert client_allowed('https://a.labs.example/client.json')
    assert not client_allowed('https://labs.example/client.json')  # *. is subdomains only
    assert not client_allowed('https://evillabs.example/client.json')
    assert not client_allowed('kBUHvMFmY3Vs9Jx2')  # a DCR client
    assert not client_allowed('https://cli.example:8443/oauth/metadata')  # another port
    assert not client_allowed('http://cli.example/oauth/metadata')  # not a CIMD client ID


def test_unlisted_client_is_refused_before_any_fetch(server, monkeypatch):
    fetched = []
    monkeypatch.setattr(cimd_module, 'fetch_document', fetched.append)
    allow('claude.ai')
    resp = Browser(server).authorize()
    assert resp.status_int >= 400
    assert 'not allowed on this site' in body(resp)
    assert fetched == []


def test_listed_client_signs_in(server, user, provider):
    allow('cli.example')
    assert issue_tokens(server, user)['access_token']


def test_a_list_closes_registration(server):
    assert register(server, INSPECTOR).status_int == 201
    allow('claude.ai')
    assert register(server, INSPECTOR).status_int == 404
    assert 'registration_endpoint' not in build_metadata(ISSUER)


def test_removing_a_host_disconnects_its_clients(server, user, provider):
    """Their access tokens are Girder tokens: they must go, not only fail introspection."""
    tokens = issue_tokens(server, user)
    allow('claude.ai', 'cli.example')
    assert McpGrant().find().count() == 1  # still listed: untouched
    allow('claude.ai')
    assert McpGrant().find().count() == 0
    assert Token().findOne({'_id': tokens['access_token']}) is None
    introspected = server.request('/mcp_auth/introspect', token=tokens['access_token']).json
    assert introspected == {'active': False}
    assert refresh(server, tokens['refresh_token']).json['error'] == 'invalid_client'
    # Listing it again brings nothing back without the user.
    allow('claude.ai', 'cli.example')
    assert refresh(server, tokens['refresh_token']).json['error'] == 'invalid_grant'
