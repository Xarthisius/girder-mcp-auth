import pytest
from girder.exceptions import ValidationException
from girder.models.setting import Setting
from girder.settings import SettingKey

from girder_mcp_auth.server import resource_servers
from girder_mcp_auth.settings import PluginSettings, get_issuer

pytestmark = pytest.mark.plugin('mcp_auth')


def test_defaults(server):
    assert Setting().get(PluginSettings.ENABLED) is False
    assert Setting().get(PluginSettings.ACCESS_TOKEN_LIFETIME) == 3600
    assert Setting().get(PluginSettings.REFRESH_TOKEN_LIFETIME) == 30
    assert Setting().get(PluginSettings.REFRESH_TOKEN_MAX_LIFETIME) == 90
    assert Setting().get(PluginSettings.DCR_ENABLED) is True
    assert Setting().get(PluginSettings.ALLOW_DATA_OWN) is False
    assert Setting().get(PluginSettings.ALLOW_ADMINS) is False
    assert Setting().get(PluginSettings.RESOURCE_SERVERS) == []


def test_issuer_from_server_root(server):
    assert get_issuer() is None
    Setting().set(SettingKey.SERVER_ROOT, 'https://Girder.Example.org/girder')
    assert get_issuer() == 'https://girder.example.org'
    Setting().set(PluginSettings.ISSUER, 'https://auth.example.org/')
    assert get_issuer() == 'https://auth.example.org'


@pytest.mark.parametrize(
    'value',
    [
        'girder.example.org',
        'https://girder.example.org/api',
        'http://girder.example.org',
        'https://user@girder.example.org',
        'https://:secret@girder.example.org',
    ],
)
def test_issuer_rejects(server, value):
    with pytest.raises(ValidationException):
        Setting().set(PluginSettings.ISSUER, value)


def test_issuer_is_stored_canonical(server):
    Setting().set(PluginSettings.ISSUER, 'https://Girder.Example.org:443/')
    assert get_issuer() == 'https://girder.example.org'


def test_issuer_allows_loopback_http(server):
    Setting().set(PluginSettings.ISSUER, 'http://localhost:8080')
    assert get_issuer() == 'http://localhost:8080'


def test_resource_servers_canonicalised(server):
    Setting().set(
        PluginSettings.RESOURCE_SERVERS,
        [{'url': 'HTTPS://MCP.example.org/mcp/', 'name': ' Example '}],
    )
    assert Setting().get(PluginSettings.RESOURCE_SERVERS) == [
        {'url': 'https://mcp.example.org/mcp', 'name': 'Example'}
    ]


@pytest.mark.parametrize(
    'value',
    [
        {'url': 'https://mcp.example.org'},
        [{'url': 'https://mcp.example.org'}],
        [{'url': 'http://mcp.example.org', 'name': 'x'}],
        [{'url': 'https://mcp.example.org/mcp#x', 'name': 'x'}],
        [
            {'url': 'https://a.example/mcp', 'name': 'x'},
            {'url': 'https://a.example/mcp/', 'name': 'y'},
        ],
    ],
)
def test_resource_servers_reject(server, value):
    with pytest.raises(ValidationException):
        Setting().set(PluginSettings.RESOURCE_SERVERS, value)


def test_lifetimes(server):
    with pytest.raises(ValidationException):
        Setting().set(PluginSettings.ACCESS_TOKEN_LIFETIME, 10)
    with pytest.raises(ValidationException):
        Setting().set(PluginSettings.ACCESS_TOKEN_LIFETIME, True)
    with pytest.raises(ValidationException):
        Setting().set(PluginSettings.REFRESH_TOKEN_LIFETIME, 91)
    with pytest.raises(ValidationException):
        Setting().set(PluginSettings.REFRESH_TOKEN_MAX_LIFETIME, 29)
    Setting().set(PluginSettings.REFRESH_TOKEN_MAX_LIFETIME, 120)
    Setting().set(PluginSettings.REFRESH_TOKEN_LIFETIME, 100)
    assert Setting().get(PluginSettings.REFRESH_TOKEN_LIFETIME) == 100


def test_booleans(server):
    with pytest.raises(ValidationException):
        Setting().set(PluginSettings.ENABLED, 'yes')


def test_values_saved_by_an_older_validator_read_canonical(server):
    """Values stored before default ports were dropped still read as canonical."""
    Setting().collection.update_one(
        {'key': PluginSettings.ISSUER},
        {'$set': {'value': 'https://girder.example.org:443'}},
        upsert=True,
    )
    Setting().collection.update_one(
        {'key': PluginSettings.RESOURCE_SERVERS},
        {'$set': {'value': [{'url': 'https://mcp.example.org:443/mcp', 'name': 'MCP'}]}},
        upsert=True,
    )
    assert get_issuer() == 'https://girder.example.org'
    assert resource_servers() == {'https://mcp.example.org/mcp': 'MCP'}
