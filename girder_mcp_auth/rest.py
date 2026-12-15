import datetime
import functools
import hmac
from urllib.parse import urlsplit

import cherrypy
from authlib.oauth2.rfc6749.errors import AccessDeniedError, OAuth2Error
from girder.api import access
from girder.api.describe import Description, autoDescribeRoute, describeRoute
from girder.api.rest import (
    Resource,
    disableAuditLog,
    getBodyJson,
    getCurrentToken,
    setResponseHeader,
)
from girder.exceptions import AccessException, RestException
from girder.models.setting import Setting
from girder.models.user import User

from . import cimd, flow, pages, ratelimit
from .models import McpClient, McpGrant, remove_unused_clients
from .pages import PageError
from .ratelimit import audit
from .scopes import mcp_scopes
from .server import (
    GirderOAuth2Request,
    Issuer,
    build_server,
    record_grant,
    resource_servers,
    revoke_grant,
)
from .settings import (
    PluginSettings,
    admin_refused,
    api_url,
    client_allowed,
    continue_allowlist_problem,
    dcr_enabled,
    get_issuer,
)
from .uri import LOOPBACK_HOSTS

INACTIVE = {'active': False}

SERVER = build_server()


def available():
    """The plugin answers only when enabled and it has an issuer to name itself by."""
    return Setting().get(PluginSettings.ENABLED) and bool(get_issuer())


def flow_endpoint(fun):
    """Answer a ``PageError`` with an HTML page; 404 everything while the plugin is off."""

    @functools.wraps(fun)
    def wrapped(*args, **kwargs):
        try:
            if not available():
                raise PageError('Not available', 'MCP sign-in is not enabled here.', 404)
            return fun(*args, **kwargs)
        except PageError as e:
            return pages.error_page(e)

    return wrapped


def _json_response(resp):
    """Send an authlib response as the endpoint's JSON body."""
    cherrypy.response.status = resp.status
    for key, value in resp.headers.items():
        if key.lower() != 'content-type':
            setResponseHeader(key, value)
    return resp.body


def _redirect(resp):
    raise cherrypy.HTTPRedirect(resp.location, 302)


def _authorize_error(oauthRequest, error):
    """Redirect an error to the client when its redirect_uri is trusted, else show it here."""
    resp = SERVER.handle_error_response(oauthRequest, error)
    if resp.location:
        # Raised before authlib's hooked response path, so iss is added here (D17).
        Issuer().add_issuer_parameter(SERVER, resp)
        _redirect(resp)
    raise PageError('Cannot connect', error.get_error_description() or error.error, resp.status)


def _authorize_request(query):
    return GirderOAuth2Request('GET', f'{api_url(get_issuer())}/authorize?{query}')


def _validated_grant(query, user=None):
    oauthRequest = _authorize_request(query)
    try:
        return SERVER.get_consent_grant(oauthRequest, end_user=user)
    except OAuth2Error as e:
        _authorize_error(oauthRequest, e)


def _deny(doc, description='The user denied the request.'):
    flow.finish_request(doc)
    grant = _validated_grant(doc['query'])
    _authorize_error(
        grant.request,
        AccessDeniedError(
            description, redirect_uri=doc['redirectUri'], state=grant.request.payload.state
        ),
    )


def _request_user(doc):
    user = doc['userId'] and User().load(doc['userId'], force=True)
    if not user:
        raise PageError('Not signed in', 'Sign-in did not complete. Start again from your app.')
    try:
        User().verifyLogin(user)
    except AccessException:
        raise PageError('Sign-in failed', 'This account cannot sign in.', 403) from None
    return user


def _sign_in(doc, client, declined=None):
    """Send the browser to sign in: straight to the provider if there is one, else a chooser.

    ``declined``: the account the browser's session is still signed in as, though the user chose
    to use another one.
    """
    links = flow.provider_links(doc['_id'])
    if len(links) == 1 and not declined:
        raise cherrypy.HTTPRedirect(links[0][1], 302)
    return pages.render(
        'chooser.html',
        'Sign in',
        client=client,
        providers=links,
        session_url=flow.continue_url(doc['_id']),
        declined=declined,
    )


class McpAuth(Resource):
    def __init__(self):
        super().__init__()
        self.resourceName = 'mcp_auth'
        self.route('GET', ('authorize',), self.authorize)
        self.route('GET', ('continue', ':requestId'), self.continueLogin)
        self.route('GET', ('consent', ':requestId'), self.consentPage)
        self.route('POST', ('consent', ':requestId'), self.consentDecision)
        self.route('POST', ('token',), self.token)
        self.route('POST', ('revoke',), self.revoke)
        self.route('POST', ('register',), self.register)
        self.route('GET', ('introspect',), self.introspect)
        self.route('GET', ('grants',), self.listGrants)
        self.route('DELETE', ('grants', ':id'), self.deleteGrant)
        self.route('GET', ('status',), self.status)

    # --- authorization code flow ---------------------------------------------------------------

    @access.public
    @describeRoute(
        Description('OAuth 2.1 authorization endpoint for MCP clients (browser).').notes(
            'Validates the request, binds it to this browser, identifies the user from an '
            'existing session or an OAuth provider login, then asks for consent.'
        )
    )
    @flow_endpoint
    def authorize(self, params):
        # Each request may fetch a client_id URL and leaves a pending request (R6).
        if ratelimit.over_limit('authorize', Setting().get(PluginSettings.AUTHORIZE_RATE_LIMIT)):
            setResponseHeader('Retry-After', ratelimit.retry_after())
            raise PageError(
                'Too many sign-ins',
                'Too many sign-ins from your network. Try again later.',
                429,
            )
        cherrypy.request.mcp_fetch_clients = True  # the one place a client_id URL is fetched
        query = cherrypy.request.query_string
        grant = _validated_grant(query)
        doc = flow.create_request(query, grant)
        user = flow.session_user()
        if user:
            flow.set_user(doc, user)
            raise cherrypy.HTTPRedirect(flow.consent_url(doc['_id']), 302)
        return _sign_in(doc, grant.client)

    @access.public
    @describeRoute(
        Description('Where a provider login returns to (browser).')
        .param('requestId', 'The pending request.', paramType='path')
        .param('error', 'Set by the OAuth plugin when the account cannot sign in.', required=False)
    )
    @flow_endpoint
    def continueLogin(self, requestId, params):
        doc = flow.load_request(requestId)
        if params.get('error'):
            _deny(doc, 'Sign-in failed: %s' % params['error'])
        if doc['userId'] is None:
            user = flow.session_user()
            if user is None:
                raise PageError(
                    'Not signed in', 'Sign-in did not complete. Start again from your app.', 403
                )
            if user['_id'] == doc.get('declinedUserId'):
                # Still the account the user chose not to use: they must sign in as another.
                return _sign_in(doc, _validated_grant(doc['query']).client, declined=user)
            flow.set_user(doc, user)
        raise cherrypy.HTTPRedirect(flow.consent_url(requestId), 302)

    @access.public
    @describeRoute(
        Description('The consent page (browser).').param(
            'requestId', 'The pending request.', paramType='path'
        )
    )
    @flow_endpoint
    def consentPage(self, requestId, params):
        doc = flow.load_request(requestId)
        if doc['userId'] is None:
            # Back from signing in after "Use another account": sign in again, not a dead end.
            return _sign_in(doc, _validated_grant(doc['query']).client)
        user = _request_user(doc)
        grant = _validated_grant(doc['query'], user)
        client = grant.client
        if admin_refused(user):
            # A page here, not an error to the client: it names the account, which a client the
            # user has not approved must not learn (D20).
            return pages.render(
                'refused.html',
                'Use another account',
                user=user,
                csrf=doc['csrf'],
                action=flow.consent_url(requestId),
            )
        redirectHost = urlsplit(doc['redirectUri']).hostname
        loopback = redirectHost in LOOPBACK_HOSTS

        existing = McpGrant().findOne(
            {'userId': user['_id'], 'clientId': client.get_client_id(), 'resource': doc['resource']}
        )
        # A remembered grant skips the page only when the user just signed in at a provider: an
        # account the browser's session picked may be a stale one, and this page is where they
        # can use another (D8). Never for a loopback redirect: any local program can claim a
        # loopback client's identity (D7, D19).
        remembered = existing and set(doc['scope']) <= set(existing['scope'])
        if remembered and doc.get('fromProvider') and not loopback:
            return self._approve(doc, user, grant, remembered=True)

        offered = mcp_scopes()
        return pages.render(
            'consent.html',
            'Allow access?',
            user=user,
            client=client,
            redirect_host=redirectHost,
            loopback=loopback,
            resource=doc['resource'],
            resource_name=resource_servers().get(doc['resource'], doc['resource']),
            scopes=[offered[s] for s in doc['scope'] if s in offered],
            csrf=doc['csrf'],
            action=flow.consent_url(requestId),
        )

    @access.public
    @describeRoute(
        Description('Record the consent decision (browser form post).')
        .param('requestId', 'The pending request.', paramType='path')
        .param('csrf', 'The form token.', paramType='formData')
        .param('decision', '"allow", "deny" or "switch" (another account).', paramType='formData')
    )
    @flow_endpoint
    def consentDecision(self, requestId, params):
        doc = flow.load_request(requestId)
        if not hmac.compare_digest(str(params.get('csrf', '')), doc['csrf']):
            raise PageError('Cannot continue', 'The form has expired. Start again.', 403)
        decision = params.get('decision')
        if decision == 'switch':
            # Forget the account the browser's session or provider chose, and sign in afresh.
            flow.forget_user(doc)
            return _sign_in(doc, _validated_grant(doc['query']).client)
        user = _request_user(doc)
        if admin_refused(user):
            _deny(doc, 'Administrators cannot connect MCP clients on this site.')
        if decision != 'allow':
            _deny(doc)
        return self._approve(doc, user, _validated_grant(doc['query'], user))

    def _approve(self, doc, user, grant, remembered=False):
        stored = record_grant(user, grant.client, doc['resource'], doc['scope'])
        grant.request.mcp_grant_id = stored['_id']
        flow.finish_request(doc)
        resp = SERVER.create_authorization_response(grant.request, grant_user=user, grant=grant)
        if not resp.location:
            raise PageError('Cannot connect', 'The request could not be completed.', resp.status)
        audit(
            'consent',
            grantId=stored['_id'],
            userId=user['_id'],
            clientId=grant.client.get_client_id(),
            resource=doc['resource'],
            scope=doc['scope'],
            remembered=remembered,
        )
        _redirect(resp)

    # --- token, revocation, registration (machine-to-machine) -----------------------------------

    def _form_endpoint(self, endpoint, respond):
        """Run an authlib endpoint that takes a form body; answer in JSON either way."""
        if not available():
            raise RestException('Not found.', 404)
        url = f'{api_url(get_issuer())}/{endpoint}'
        request = GirderOAuth2Request(
            'POST', url, form=cherrypy.request.body.params, headers=cherrypy.request.headers
        )
        return _json_response(respond(request))

    @access.public
    @describeRoute(
        Description('OAuth 2.1 token endpoint: authorization_code and refresh_token grants.')
    )
    def token(self, params):
        return self._form_endpoint('token', SERVER.create_token_response)

    @access.public
    @describeRoute(Description('RFC 7009 token revocation.'))
    def revoke(self, params):
        return self._form_endpoint(
            'revoke', lambda request: SERVER.create_endpoint_response('revocation', request)
        )

    @access.public
    @describeRoute(Description('RFC 7591 dynamic client registration (public clients only).'))
    def register(self, params):
        if not available() or not dcr_enabled():
            raise RestException('Not found.', 404)
        if ratelimit.over_limit('register', Setting().get(PluginSettings.DCR_RATE_LIMIT)):
            cherrypy.response.status = 429
            setResponseHeader('Retry-After', ratelimit.retry_after())
            return {
                'error': 'temporarily_unavailable',
                'error_description': 'Too many registrations from your network. Try again later.',
            }
        remove_unused_clients()
        if McpClient().find({'source': 'dcr'}).count() >= Setting().get(
            PluginSettings.DCR_MAX_CLIENTS
        ):
            cherrypy.response.status = 503
            return {
                'error': 'temporarily_unavailable',
                'error_description': 'Client registration is closed.',
            }
        url = f'{api_url(get_issuer())}/register'
        request = ('POST', url, getBodyJson(), cherrypy.request.headers)
        return _json_response(SERVER.create_endpoint_response('client_registration', request))

    # --- introspection and grant management --------------------------------------------------

    @access.public
    @autoDescribeRoute(
        Description('Describe the MCP access token sent with this request (RFC 7662 shape).').notes(
            'Called by an MCP resource server with the token it is checking, as '
            '<code>Girder-Token</code>. Answers only for that token, so it needs no other '
            'credential (mcp-auth D15). Any token that is not a live MCP token — missing, '
            'unknown, expired, a web session, or one whose user is no longer enabled — is '
            'reported as <code>{"active": false}</code>.'
        )
    )
    @disableAuditLog  # called on every resource-server cache miss; nothing worth keeping
    def introspect(self):
        setResponseHeader('Cache-Control', 'no-store')
        if not available():
            return INACTIVE
        # The resource server sends the token as a header; getCurrentToken never reads cookies
        # here, and it returns the token whatever this endpoint's scopes are.
        token = getCurrentToken()
        if not token or 'mcp' not in token or 'userId' not in token:
            return INACTIVE
        # Token().load does not check expiry, and the TTL monitor deletes lazily.
        if token['expires'] <= datetime.datetime.now(datetime.UTC):
            return INACTIVE
        # Core does not check user status per request; a disabled user's token stops here.
        user = User().load(token['userId'], force=True, fields=['status', 'admin'])
        if not user or user.get('status', 'enabled') != 'enabled' or admin_refused(user):
            return INACTIVE
        mcp = token['mcp']
        # A resource server removed from the settings is decommissioned, and a client whose host
        # is no longer allowed is cut off (D25): their tokens stop here.
        if mcp['resource'] not in resource_servers() or not client_allowed(mcp['clientId']):
            return INACTIVE
        return {
            'active': True,
            'scope': ' '.join(sorted(token['scope'])),
            'client_id': mcp['clientId'],
            'sub': str(token['userId']),
            'aud': mcp['resource'],
            'iss': get_issuer(),
            'exp': int(token['expires'].timestamp()),
            'iat': int(token['created'].timestamp()),
            'token_type': 'Bearer',
        }

    @access.user
    @autoDescribeRoute(
        Description("List the MCP clients connected to the current user's account.").notes(
            'Needs a web session: an MCP token cannot list or revoke grants.'
        )
    )
    def listGrants(self):
        user = self.getCurrentUser()
        names = resource_servers()
        offered = mcp_scopes()
        return [
            {
                '_id': grant['_id'],
                'clientId': grant['clientId'],
                'clientName': grant.get('clientName'),
                # Shown next to the self-chosen name, as on the consent page (R4); None for a DCR
                # client, whose name nothing vouches for.
                'clientHost': urlsplit(grant['clientId']).hostname
                if cimd.is_cimd_client_id(grant['clientId'])
                else None,
                'resource': grant['resource'],
                'resourceName': names.get(grant['resource'], grant['resource']),
                'scope': grant['scope'],
                'scopeNames': [offered[s].name if s in offered else s for s in grant['scope']],
                'created': grant['created'],
                'lastUsed': grant.get('lastUsed'),
            }
            for grant in McpGrant().find({'userId': user['_id']}, sort=[('created', -1)])
        ]

    @access.user
    @autoDescribeRoute(
        Description(
            'Disconnect an MCP client: delete the grant and every token issued under it.'
        ).modelParam('id', model=McpGrant, destName='grant')
    )
    def deleteGrant(self, grant):
        user = self.getCurrentUser()
        if grant['userId'] != user['_id'] and not user['admin']:
            raise AccessException('This grant belongs to another user.')
        revoke_grant(grant['_id'])
        # By the grant's user or an admin: the audit record's own userId says which.
        audit(
            'grant_disconnect',
            grantId=grant['_id'],
            userId=grant['userId'],
            clientId=grant['clientId'],
        )

    @access.admin
    @autoDescribeRoute(
        Description('What the admin page shows: the issuer in effect and any setup problem.')
    )
    def status(self):
        issuer = get_issuer()
        problems = [continue_allowlist_problem(), ratelimit.proxy_problem()]
        return {
            'issuer': issuer,
            'continuePrefix': f'{api_url(issuer)}/continue' if issuer else None,
            'problems': [p for p in problems if p],
        }
