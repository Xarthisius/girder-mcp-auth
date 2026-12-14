import json
import urllib.error
import urllib.request

import pytest
from authlib.oauth2.rfc8414 import AuthorizationServerMetadata
from authlib.oauth2.rfc9207 import AuthorizationServerMetadata as IssMetadata
from girder.models.setting import Setting
from pytest_girder.assertions import assertStatus, assertStatusOk
from pytest_girder.utils import getResponseBody

from girder_mcp_auth.metadata import WELL_KNOWN_PATH
from girder_mcp_auth.settings import PluginSettings

from .conftest import ISSUER

pytestmark = pytest.mark.plugin('mcp_auth')


def get_metadata(server, method='GET'):
    return server.request(
        path='', prefix='', appPrefix=WELL_KNOWN_PATH, method=method, isJson=False
    )


def test_not_served_until_enabled(server):
    assertStatus(get_metadata(server), 404)
    Setting().set(PluginSettings.ENABLED, True)
    assertStatus(get_metadata(server), 404)  # still no issuer


def test_metadata(enabled):
    resp = get_metadata(enabled)
    assertStatusOk(resp)
    assert resp.headers['Content-Type'] == 'application/json'
    assert resp.headers['Access-Control-Allow-Origin'] == '*'
    doc = json.loads(getResponseBody(resp))

    # RFC 8414 field rules, plus RFC 9207's flag.
    AuthorizationServerMetadata(doc).validate(metadata_classes=[IssMetadata])

    api = f'{ISSUER}/api/v1/mcp_auth'
    assert doc['issuer'] == ISSUER
    assert doc['authorization_endpoint'] == f'{api}/authorize'
    assert doc['token_endpoint'] == f'{api}/token'
    assert doc['revocation_endpoint'] == f'{api}/revoke'
    assert doc['registration_endpoint'] == f'{api}/register'
    # What the clients in P0.1 look for.
    assert doc['code_challenge_methods_supported'] == ['S256']
    assert doc['token_endpoint_auth_methods_supported'] == ['none']
    assert doc['client_id_metadata_document_supported'] is True
    assert doc['authorization_response_iss_parameter_supported'] is True
    assert 'offline_access' not in doc['scopes_supported']
    assert 'core.user_auth' not in doc['scopes_supported']
    assert doc['scopes_supported'] == ['core.data.read', 'core.data.write', 'core.user_info.read']


def test_dcr_off_drops_registration_endpoint(enabled):
    Setting().set(PluginSettings.DCR_ENABLED, False)
    doc = json.loads(getResponseBody(get_metadata(enabled)))
    assert 'registration_endpoint' not in doc


def test_cors_preflight(enabled):
    resp = get_metadata(enabled, method='OPTIONS')
    assertStatusOk(resp)
    assert resp.headers['Access-Control-Allow-Origin'] == '*'


def test_web_client_root_unaffected(enabled):
    # The static root is still mounted where it was.
    assert '' in enabled.serverRoot.apps
    assert WELL_KNOWN_PATH in enabled.serverRoot.apps


def test_metadata_through_asgi_bridge(asgiBoundServer):
    """The host-root mount and the API both answer through Girder's real ASGI app."""
    Setting().set(PluginSettings.ISSUER, ISSUER)
    Setting().set(PluginSettings.ENABLED, True)
    base = f'http://127.0.0.1:{asgiBoundServer.boundPort}'
    with urllib.request.urlopen(base + WELL_KNOWN_PATH) as resp:  # noqa: S310
        assert json.load(resp)['issuer'] == ISSUER
    with urllib.request.urlopen(base + '/api/v1/mcp_auth/introspect') as resp:  # noqa: S310
        assert json.load(resp) == {'active': False}
