import datetime

import pytest

ISSUER = 'https://girder.example.org'
RESOURCE = 'https://mcp.example.org/mcp'


@pytest.fixture
def enabled(server):
    from girder.models.setting import Setting

    from girder_mcp_auth.settings import PluginSettings

    Setting().set(PluginSettings.ISSUER, ISSUER)
    Setting().set(PluginSettings.RESOURCE_SERVERS, [{'url': RESOURCE, 'name': 'Example MCP'}])
    Setting().set(PluginSettings.ENABLED, True)
    yield server


@pytest.fixture
def make_mcp_token():
    """A Girder token shaped like the ones P2 will issue (mcp-auth D2)."""
    from girder.models.token import Token

    def make(user, scope=('core.data.read',), hours=1.0, resource=RESOURCE):
        token = Token().createToken(user, days=hours / 24, scope=list(scope))
        token['mcp'] = {
            'clientId': 'https://client.example/cimd',
            'resource': resource,
            'grantId': 'g1',
        }
        return Token().save(token)

    return make


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)
