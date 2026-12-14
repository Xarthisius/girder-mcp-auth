"""The pending authorization request between /authorize and the code (mcp-auth D8, D14).

A request is bound to the browser that started it by a nonce cookie whose hash is stored on the
request. The cookie's path is the API root, so the browser also sends it to the OAuth provider's
callback: an identity is recorded on a request only from the browser that holds its nonce.
"""

import datetime
import hmac
import secrets

import cherrypy
from girder.constants import TokenScope
from girder.exceptions import AccessException
from girder.models.setting import Setting
from girder.models.token import Token
from girder.models.user import User
from girder_oauth import providers
from girder_oauth.settings import PluginSettings as OAuthSettings

from .models import McpAuthRequest
from .pages import PageError
from .server import hash_secret, utcnow
from .settings import api_url, get_issuer

REQUEST_LIFETIME = datetime.timedelta(minutes=15)
COOKIE_PATH = '/api/v1'


def _cookie_name(requestId):
    return 'mcp_auth_%s' % requestId


def create_request(query, grant):
    """Store a validated authorization request and bind it to this browser."""
    request = grant.request
    requestId = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(32)
    now = utcnow()
    doc = McpAuthRequest().save(
        {
            '_id': requestId,
            'query': query,
            'clientId': request.client.get_client_id(),
            'redirectUri': request.payload.redirect_uri,
            'scope': request.mcp_scopes,
            'resource': request.mcp_resource,
            'nonceHash': hash_secret(nonce),
            'csrf': secrets.token_urlsafe(32),
            'userId': None,
            'created': now,
            'expires': now + REQUEST_LIFETIME,
        }
    )
    cookie = cherrypy.response.cookie
    name = _cookie_name(requestId)
    cookie[name] = nonce
    cookie[name]['path'] = COOKIE_PATH
    cookie[name]['max-age'] = int(REQUEST_LIFETIME.total_seconds())
    cookie[name]['httponly'] = True
    # Lax: the cookie still rides the provider's top-level redirect back to the callback.
    cookie[name]['samesite'] = 'Lax'
    if cherrypy.request.scheme == 'https' or cherrypy.request.base.startswith('https'):
        cookie[name]['secure'] = True
    return doc


def _nonce_matches(doc):
    cookie = cherrypy.request.cookie.get(_cookie_name(doc['_id']))
    return cookie is not None and hmac.compare_digest(hash_secret(cookie.value), doc['nonceHash'])


def load_request(requestId):
    """The pending request, if it is live and this browser started it; else a ``PageError``."""
    doc = McpAuthRequest().findOne({'_id': requestId})
    if doc is None or doc['expires'] <= utcnow():
        raise PageError('Sign-in expired', 'This sign-in has expired. Start again from your app.')
    if not _nonce_matches(doc):
        raise PageError(
            'Wrong browser',
            'This sign-in was started in a different browser. Start again from your app, in the '
            'browser it opens.',
            403,
        )
    if doc.get('failed'):
        raise PageError('Sign-in failed', doc['failed'], 403)
    return doc


def finish_request(doc):
    McpAuthRequest().removeWithQuery({'_id': doc['_id']})
    cookie = cherrypy.response.cookie
    name = _cookie_name(doc['_id'])
    cookie[name] = ''
    cookie[name]['path'] = COOKIE_PATH
    cookie[name]['max-age'] = 0


def set_user(doc, user):
    McpAuthRequest().update({'_id': doc['_id']}, {'$set': {'userId': user['_id']}})
    doc['userId'] = user['_id']


def session_user():
    """The user of an existing Girder web session in this browser, or None (D8a)."""
    cookie = cherrypy.request.cookie.get('girderToken')
    if cookie is None:
        return None
    token = Token().load(cookie.value, force=True, objectId=False)
    if (
        token is None
        or 'userId' not in token
        or 'mcp' in token
        or TokenScope.USER_AUTH not in token.get('scope', ())
        or token['expires'] <= utcnow()
    ):
        return None
    user = User().load(token['userId'], force=True)
    try:
        User().verifyLogin(user)
    except AccessException:
        return None
    return user


def continue_url(requestId):
    return f'{api_url(get_issuer())}/continue/{requestId}'


def consent_url(requestId):
    return f'{api_url(get_issuer())}/consent/{requestId}'


def provider_links(requestId):
    """``[(name, url)]`` for the enabled OAuth providers, all sharing one state token.

    The state is the OAuth plugin's own ``<csrfTokenId>.<redirect>`` format, which its callback
    validates (and ``tests/test_flow.py`` pins).
    """
    enabled = Setting().get(OAuthSettings.PROVIDERS_ENABLED)
    available = [p for name, p in providers.idMap.items() if name in enabled]
    if not available:
        return []
    csrf = Token().createToken(days=0.25)
    state = '%s.%s' % (csrf['_id'], continue_url(requestId))
    return [(p.getProviderName(external=True), p.getUrl(state)) for p in available]


def on_oauth_callback(event):
    """``oauth.auth_callback.after``: record the user on an MCP request; never mint a token."""
    issuer = get_issuer()
    if not issuer:
        return
    _, _, redirect = cherrypy.request.params.get('state', '').partition('.')
    prefix = f'{api_url(issuer)}/continue/'
    if not redirect.startswith(prefix):
        return  # an ordinary login
    # The callback now redirects to /continue without minting a Girder token or touching the
    # browser's existing session cookie (D8).
    event.preventDefault()
    doc = McpAuthRequest().findOne({'_id': redirect[len(prefix) :]})
    if doc is None or doc['expires'] <= utcnow() or doc['userId'] is not None:
        return
    if not _nonce_matches(doc):
        # Someone else's sign-in link: never attach this identity to that request (D14).
        McpAuthRequest().update(
            {'_id': doc['_id']},
            {
                '$set': {
                    'failed': 'This sign-in was completed in a different browser than the one that '
                    'started it. Start again from your app.'
                }
            },
        )
        return
    set_user(doc, event.info['user'])
