"""The pending authorization request between /authorize and the code (mcp-auth D8, D14).

A request is bound to the browser that started it: the browser holds a random ID in a cookie,
and the request stores its hash. The browser also sends the cookie to the OAuth provider's
callback: an identity is recorded on a request only from the browser that started it.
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


def _secure():
    # From the issuer, not the request: behind a TLS-terminating proxy CherryPy sees http.
    return get_issuer().startswith('https')


def _cookie_name():
    """One cookie per browser, not per request, so a page that opens /authorize again and again
    cannot grow the browser's cookie header past a proxy's limit (D14).

    ``__Host-`` on https: only this host, over https, can set it, so a sibling subdomain or an
    injected plain-http response cannot plant a browser ID it also knows (R13). Browsers refuse
    the prefix without ``Secure``, so plain-http development on loopback keeps the bare name.
    """
    return '__Host-mcp_auth_browser' if _secure() else 'mcp_auth_browser'


def _browser_id():
    cookie = cherrypy.request.cookie.get(_cookie_name())
    return cookie.value if cookie is not None else None


def create_request(query, grant):
    """Store an authorization request and bind it to this browser.

    An anonymous user's request may hold an error that authlib defers until after sign-in
    (RFC 9700 §4.11.2), so it may lack the scopes and resource; the consent page validates the
    request again, with the user, and redirects that error to the client then.
    """
    request = grant.request
    requestId = secrets.token_urlsafe(24)
    browserId = _browser_id() or secrets.token_urlsafe(32)
    now = utcnow()
    doc = McpAuthRequest().save(
        {
            '_id': requestId,
            'query': query,
            'clientId': request.client.get_client_id(),
            'redirectUri': request.payload.redirect_uri,
            'scope': getattr(request, 'mcp_scopes', None),
            'resource': getattr(request, 'mcp_resource', None),
            'browserHash': hash_secret(browserId),
            'csrf': secrets.token_urlsafe(32),
            'userId': None,
            'created': now,
            'expires': now + REQUEST_LIFETIME,
        }
    )
    name = _cookie_name()
    cookie = cherrypy.response.cookie
    cookie[name] = browserId
    # /, which __Host- requires, also reaches the OAuth callback under /api/v1.
    cookie[name]['path'] = '/'
    cookie[name]['max-age'] = int(REQUEST_LIFETIME.total_seconds())
    cookie[name]['httponly'] = True
    # Lax: the cookie still rides the provider's top-level redirect back to the callback.
    cookie[name]['samesite'] = 'Lax'
    if _secure():
        cookie[name]['secure'] = True
    return doc


def _same_browser(doc):
    browserId = _browser_id()
    return browserId is not None and hmac.compare_digest(hash_secret(browserId), doc['browserHash'])


def load_request(requestId):
    """The pending request, if it is live and this browser started it; else a ``PageError``."""
    doc = McpAuthRequest().findOne({'_id': requestId})
    if doc is None or doc['expires'] <= utcnow():
        raise PageError('Sign-in expired', 'This sign-in has expired. Start again from your app.')
    if not _same_browser(doc):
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
    # The browser cookie stays: other sign-ins from this browser may still be pending.
    McpAuthRequest().removeWithQuery({'_id': doc['_id']})


def _update(doc, **fields):
    doc.update(fields)
    McpAuthRequest().update({'_id': doc['_id']}, {'$set': fields})


def set_user(doc, user, fromProvider=False):
    """Record who is signing in, and whether they just signed in at a provider (D7).

    A provider may hand back the account the user declined (it is still signed in there): that
    account counts as not chosen, so consent is asked again.
    """
    chosen = fromProvider and user['_id'] != doc.get('declinedUserId')
    _update(doc, userId=user['_id'], fromProvider=chosen)


def forget_user(doc):
    """Forget who is signing in, to sign in as someone else. They are remembered as declined, so
    the browser's session, which a web logout can leave live, cannot pick them again (D8)."""
    # A second switch (say, after Back) has no account to forget: keep the one declined before.
    _update(doc, userId=None, declinedUserId=doc['userId'] or doc.get('declinedUserId'))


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
    # The OAuth plugin's CSRF token: needed only while this request lives (R6).
    csrf = Token().createToken(days=REQUEST_LIFETIME / datetime.timedelta(days=1))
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
    if not _same_browser(doc):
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
    set_user(doc, event.info['user'], fromProvider=True)
