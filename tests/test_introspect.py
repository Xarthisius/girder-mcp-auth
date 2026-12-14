import datetime

import pytest
from girder.models.setting import Setting
from girder.models.token import Token
from girder.models.user import User
from pytest_girder.assertions import assertStatusOk

from girder_mcp_auth.settings import PluginSettings

from .conftest import ISSUER, RESOURCE, utcnow

pytestmark = pytest.mark.plugin('mcp_auth')


def introspect(server, token=None, **kwargs):
    resp = server.request('/mcp_auth/introspect', token=token, **kwargs)
    assertStatusOk(resp)
    assert resp.headers['Cache-Control'] == 'no-store'
    return resp.json


def test_live_mcp_token(enabled, user, make_mcp_token):
    token = make_mcp_token(user, scope=('core.data.write', 'core.data.read'))
    body = introspect(enabled, token)
    assert body['active'] is True
    assert body['scope'] == 'core.data.read core.data.write'
    assert body['client_id'] == 'https://client.example/cimd'
    assert body['sub'] == str(user['_id'])
    assert body['aud'] == RESOURCE
    assert body['iss'] == ISSUER
    assert body['token_type'] == 'Bearer'
    assert abs(body['exp'] - (utcnow() + datetime.timedelta(hours=1)).timestamp()) < 5


def test_no_token(enabled):
    assert introspect(enabled) == {'active': False}


def test_unknown_token(enabled):
    assert introspect(enabled, 'x' * 64) == {'active': False}


def test_web_session_token_is_not_an_mcp_token(enabled, user):
    assert introspect(enabled, Token().createToken(user)) == {'active': False}


def test_expired_token(enabled, user, make_mcp_token):
    token = make_mcp_token(user)
    token['expires'] = utcnow() - datetime.timedelta(seconds=1)
    Token().save(token)  # the TTL monitor has not deleted it yet
    assert introspect(enabled, token) == {'active': False}


def test_disabled_user(enabled, user, make_mcp_token):
    token = make_mcp_token(user)
    user['status'] = 'disabled'
    User().save(user)
    assert introspect(enabled, token) == {'active': False}


def test_plugin_disabled(enabled, user, make_mcp_token):
    token = make_mcp_token(user)
    Setting().set(PluginSettings.ENABLED, False)
    assert introspect(enabled, token) == {'active': False}


def test_cookie_is_ignored(enabled, user, make_mcp_token):
    token = make_mcp_token(user)
    body = introspect(enabled, cookie='girderToken=%s' % token['_id'])
    assert body == {'active': False}
