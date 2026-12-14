import pytest
from girder.constants import TokenScope
from girder.exceptions import ValidationException
from girder.models.setting import Setting

from girder_mcp_auth.scopes import expand_scopes, mcp_scopes, register_mcp_scope
from girder_mcp_auth.settings import PluginSettings

pytestmark = pytest.mark.plugin('mcp_auth')


def test_core_scopes_on_offer(server):
    assert set(mcp_scopes()) == {
        TokenScope.USER_INFO_READ,
        TokenScope.DATA_READ,
        TokenScope.DATA_WRITE,
    }
    Setting().set(PluginSettings.ALLOW_DATA_OWN, True)
    assert TokenScope.DATA_OWN in mcp_scopes()


@pytest.mark.parametrize(
    'scope',
    [
        TokenScope.USER_AUTH,
        TokenScope.TEMPORARY_USER_AUTH,
        TokenScope.ANONYMOUS_SESSION,
        TokenScope.EMAIL_VERIFICATION,
        TokenScope.SETTINGS_READ,  # admin scope
        TokenScope.PLUGINS_READ,
    ],
)
def test_session_and_admin_scopes_refused(server, scope):
    with pytest.raises(ValueError, match='D3'):
        register_mcp_scope(scope, 'x', 'y')


def test_register_adopter_scope(server):
    register_mcp_scope(
        'example.jobs.read', 'Read jobs', 'See your jobs.', implies=(TokenScope.DATA_READ,)
    )
    assert 'example.jobs.read' in TokenScope.scopeIds()
    assert mcp_scopes()['example.jobs.read'].description == 'See your jobs.'
    # Re-registering (a reloaded plugin) does not describe it to Girder twice.
    register_mcp_scope('example.jobs.read', 'Read jobs', 'See your jobs.')
    custom = [s['id'] for s in TokenScope.listScopes()['custom']]
    assert custom.count('example.jobs.read') == 1


def test_implies_must_be_registered(server):
    with pytest.raises(ValueError, match='unregistered'):
        register_mcp_scope('example.a', 'a', 'a', implies=('example.nope',))


def test_bad_ids(server):
    for bad in ('', 'has space'):
        with pytest.raises(ValueError):
            register_mcp_scope(bad, 'x', 'y')


def test_expand_scopes(server):
    assert expand_scopes([TokenScope.DATA_WRITE]) == {TokenScope.DATA_WRITE, TokenScope.DATA_READ}
    with pytest.raises(ValidationException):
        expand_scopes([TokenScope.DATA_OWN])  # not allowed by default
    with pytest.raises(ValidationException):
        expand_scopes([TokenScope.USER_AUTH])
    Setting().set(PluginSettings.ALLOW_DATA_OWN, True)
    assert expand_scopes([TokenScope.DATA_OWN]) == {
        TokenScope.DATA_OWN,
        TokenScope.DATA_WRITE,
        TokenScope.DATA_READ,
    }
