import logging

import pytest
from girder.models.setting import Setting
from girder.models.token import Token
from girder_oauth.settings import PluginSettings as OAuthSettings

from girder_mcp_auth.models import ALL_MODELS
from girder_mcp_auth.plugin import check_continue_allowlist
from girder_mcp_auth.settings import PluginSettings

pytestmark = pytest.mark.plugin('mcp_auth')

CONTINUE = 'https://girder.example.org/api/v1/mcp_auth/continue'


def index_keys(model):
    return {
        tuple(field for field, _ in spec['key']): spec
        for spec in model().collection.index_information().values()
    }


def test_collections_and_indexes(server):
    expected = {
        'mcp_auth_client': {('clientId',), ('created',)},
        'mcp_auth_request': {('expires',)},
        'mcp_auth_code': {('codeHash',), ('expires',)},
        'mcp_auth_grant': {('userId', 'clientId', 'resource')},
        'mcp_auth_refresh': {('tokenHash',), ('grantId',), ('userId',), ('expires',)},
    }
    for model in ALL_MODELS:
        keys = index_keys(model)
        assert expected[model().name] <= set(keys), model().name
        if ('expires',) in keys:
            assert keys[('expires',)]['expireAfterSeconds'] == 0
    for unique in (
        ('clientId',),
        ('codeHash',),
        ('tokenHash',),
        ('userId', 'clientId', 'resource'),
    ):
        owner = next(m for m in ALL_MODELS if unique in index_keys(m))
        assert index_keys(owner)[unique].get('unique') is True

    token_keys = index_keys(Token)
    assert token_keys[('mcp.grantId',)].get('sparse') is True


def test_oauth_plugin_loaded(server):
    from girder.plugin import loadedPlugins

    assert 'oauth' in loadedPlugins()


@pytest.mark.usefixtures('enabled')
class TestAllowlist:
    def test_missing_issuer(self, caplog):
        Setting().set(PluginSettings.ISSUER, '')
        with caplog.at_level(logging.ERROR):
            assert check_continue_allowlist() is False
        assert 'no issuer' in caplog.text

    def test_empty_allowlist(self, caplog):
        with caplog.at_level(logging.ERROR):
            assert check_continue_allowlist() is False
        assert CONTINUE in caplog.text

    def test_wrong_allowlist(self, caplog):
        Setting().set(OAuthSettings.ALLOWED_REDIRECTS, ['https://girder.example.org/app'])
        with caplog.at_level(logging.ERROR):
            assert check_continue_allowlist() is False
        assert 'will be refused' in caplog.text

    @pytest.mark.parametrize(
        'entry',
        [
            CONTINUE,
            'https://girder.example.org/api/v1/mcp_auth',
            'https://girder.example.org',
        ],
    )
    def test_allowed(self, entry):
        Setting().set(OAuthSettings.ALLOWED_REDIRECTS, [entry])
        assert check_continue_allowlist() is True


def test_disabled_skips_check(server):
    assert check_continue_allowlist() is True
