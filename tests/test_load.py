import pytest
from girder.models.setting import Setting
from girder.models.token import Token
from girder_oauth.settings import PluginSettings as OAuthSettings

from girder_mcp_auth.models import ALL_MODELS
from girder_mcp_auth.settings import PluginSettings, continue_allowlist_problem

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
        'mcp_auth_rate': {('expires',)},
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
    def test_missing_issuer(self):
        Setting().set(PluginSettings.ISSUER, '')
        assert 'no issuer' in continue_allowlist_problem()

    def test_empty_allowlist(self):
        assert CONTINUE in continue_allowlist_problem()

    def test_wrong_allowlist(self):
        Setting().set(OAuthSettings.ALLOWED_REDIRECTS, ['https://girder.example.org/app'])
        assert 'will be refused' in continue_allowlist_problem()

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
        assert continue_allowlist_problem() is None

    def test_status_for_the_admin_page(self, server, admin, user):
        status = server.request('/mcp_auth/status', user=admin).json
        assert status['issuer'] == 'https://girder.example.org'
        assert status['continuePrefix'] == CONTINUE
        assert any(CONTINUE in p for p in status['problems'])
        assert server.request('/mcp_auth/status', user=user).status_int == 403


def test_disabled_skips_check(server):
    assert continue_allowlist_problem() is None


def test_web_client_is_served(server):
    """The grants tab and admin page ship as one bundle, which the web app loads."""
    files = server.request('/system/plugin_static_files').json
    assert any('plugin_static/mcp_auth/girder-plugin-mcp-auth.umd.cjs' in js for js in files['js'])
