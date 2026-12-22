"""authlib's grant mechanics on Girder's storage (mcp-auth D12).

authlib supplies the code grant, PKCE, refresh rotation, revocation and registration. This module
adds what it lacks (P0.5): RFC 8707 ``resource``, CIMD clients, RFC 8252 loopback matching,
S256-only PKCE, and ``iss`` on errors raised before the hooked response path.
"""

import datetime
import hashlib
import secrets
import time
from urllib.parse import parse_qs, urlsplit

import cherrypy
from authlib.oauth2 import AuthorizationServer, OAuth2Request
from authlib.oauth2.rfc6749 import ClientMixin, grants
from authlib.oauth2.rfc6749.errors import (
    InvalidClientError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    OAuth2Error,
)
from authlib.oauth2.rfc6749.requests import BasicOAuth2Payload, JsonRequest
from authlib.oauth2.rfc6749.util import scope_to_list
from authlib.oauth2.rfc7009 import RevocationEndpoint
from authlib.oauth2.rfc7591 import ClientRegistrationEndpoint
from authlib.oauth2.rfc7591.errors import InvalidRedirectURIError
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oauth2.rfc9207 import IssuerParameter
from bson import ObjectId
from girder.exceptions import AccessException, ValidationException
from girder.models.setting import Setting
from girder.models.token import Token
from girder.models.user import User
from pymongo import ReturnDocument

from . import cimd
from .metadata import build_metadata
from .models import McpAuthCode, McpClient, McpGrant, McpRefreshToken
from .ratelimit import audit
from .scopes import expand_scopes
from .settings import PluginSettings, admin_refused, client_allowed, get_issuer
from .uri import LOOPBACK_HOSTS, canonical_resource, is_secure_or_loopback


def utcnow():
    return datetime.datetime.now(datetime.UTC)


def hash_secret(value):
    return hashlib.sha256(value.encode('utf8')).hexdigest()


class InvalidTargetError(OAuth2Error):
    """RFC 8707 §2. authlib has no such error class."""

    error = 'invalid_target'


# --- request / response ------------------------------------------------------------------------


class GirderOAuth2Request(OAuth2Request):
    """Built by the REST layer from ``cherrypy.request``: query args, form body, headers.

    Girder core already refuses a repeated parameter (RFC 6749 §3.1), so each has one value.
    """

    def __init__(self, method, url, form=None, headers=None):
        super().__init__(method, url, headers=headers or {})
        self._args = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        self._form = dict(form or {})
        self.payload = BasicOAuth2Payload({**self._args, **self._form})
        # Filled in by our grants; read by save_token / save_authorization_code.
        self.mcp_resource = None
        self.mcp_grant_id = None
        self.mcp_chain_id = None
        self.mcp_chain_started = None

    @property
    def args(self):
        return self._args

    @property
    def form(self):
        return self._form


class Response:
    """authlib's response; the REST layer turns it into a redirect or a JSON body."""

    def __init__(self, status, body, headers):
        self.status = status
        self.body = body
        self.headers = dict(headers)

    @property
    def location(self):
        return self.headers.get('Location')

    @location.setter
    def location(self, value):
        self.headers['Location'] = value


# --- clients ------------------------------------------------------------------------------------


def redirect_uri_matches(requested, declared):
    """Exact match, except that a loopback redirect ignores the port (RFC 8252 §7.3, D6)."""
    if requested == declared:
        return True
    r, d = urlsplit(requested), urlsplit(declared)
    return (
        r.scheme == d.scheme == 'http'
        and r.hostname is not None
        and r.hostname == d.hostname
        and r.hostname in LOOPBACK_HOSTS
        and r.path == d.path
        and r.query == d.query
        and not r.fragment
    )


class Client(ClientMixin):
    def __init__(self, doc):
        self.doc = doc
        self.metadata = doc['metadata']

    @property
    def name(self):
        return (
            self.metadata.get('client_name')
            or urlsplit(self.doc['clientId']).hostname
            or (self.doc['clientId'])
        )

    @property
    def host(self):
        """The domain that publishes a CIMD client's metadata, which pages show next to its
        self-chosen name; None for a DCR client, whose name nothing vouches for."""
        return cimd.client_host(self.doc['clientId'])

    def get_client_id(self):
        return self.doc['clientId']

    def get_default_redirect_uri(self):
        return None  # redirect_uri is always required

    def get_allowed_scope(self, scope):
        return scope or ''

    def check_redirect_uri(self, redirect_uri):
        return any(redirect_uri_matches(redirect_uri, d) for d in self.metadata['redirect_uris'])

    def check_client_secret(self, client_secret):
        return False

    def check_endpoint_auth_method(self, method, endpoint):
        return method == 'none'

    def check_response_type(self, response_type):
        return response_type == 'code'

    def check_grant_type(self, grant_type):
        # RFC 7591 defaults an absent grant_types to authorization_code alone; clients that omit
        # it still expect to stay signed in, so refresh is allowed too (D19).
        return grant_type in (
            self.metadata.get('grant_types') or ('authorization_code', 'refresh_token')
        )


def query_client(client_id):
    if not client_id:
        return None
    # Before any fetch, and on every endpoint: a host taken off the list ends its clients (D25).
    if not client_allowed(client_id):
        raise InvalidClientError(description='This client is not allowed on this site.')
    if cimd.is_cimd_client_id(client_id):
        try:
            # Only /authorize fetches a client_id URL it has not seen: every real client passes
            # it first, so /token and /revoke cannot be made to fetch arbitrary URLs (R6).
            unknown = getattr(cherrypy.request, 'mcp_fetch_clients', False)
            return Client(cimd.load_client(client_id, fetch_unknown=unknown))
        except cimd.CimdError as e:
            raise InvalidClientError(description=str(e)) from None
    doc = McpClient().findOne({'clientId': client_id, 'source': 'dcr'})
    return Client(doc) if doc else None


# --- resource (RFC 8707, D18) --------------------------------------------------------------------


def resource_servers():
    # Canonical again: a URL saved by an older validator may keep a default port.
    servers = Setting().get(PluginSettings.RESOURCE_SERVERS)
    return {canonical_resource(s['url']): s['name'] for s in servers}


def check_resource(request, redirect_uri=None):
    """The canonical resource this request is for, or an error (redirected when we can)."""
    ctx = {'redirect_uri': redirect_uri, 'state': request.payload.state} if redirect_uri else {}
    servers = resource_servers()
    resource = request.payload.data.get('resource')
    if not resource:
        raise InvalidTargetError('The resource parameter is required.', **ctx)
    try:
        resource = canonical_resource(resource)
    except ValueError:
        raise InvalidTargetError('Invalid resource.', **ctx) from None
    if resource not in servers:
        raise InvalidTargetError('Unknown resource: %s' % resource, **ctx)
    return resource


# --- grants -------------------------------------------------------------------------------------


class S256CodeChallenge(CodeChallenge):
    """PKCE, S256 only, required at /authorize (stock authlib defers a missing one to /token)."""

    SUPPORTED_CODE_CHALLENGE_METHOD = ('S256',)
    DEFAULT_CODE_CHALLENGE_METHOD = 'S256'

    def validate_code_challenge(self, grant, redirect_uri):
        data = grant.request.payload.data
        if not data.get('code_challenge') or data.get('code_challenge_method') != 'S256':
            raise InvalidRequestError(
                'PKCE with code_challenge_method=S256 is required.',
                redirect_uri=redirect_uri,
                state=grant.request.payload.state,
            )
        return super().validate_code_challenge(grant, redirect_uri)

    def is_code_challenge_required(self, request):
        return True

    def get_authorization_code_challenge(self, code):
        return code['codeChallenge']

    def get_authorization_code_challenge_method(self, code):
        return code['codeChallengeMethod']


class AuthorizationCode(dict):
    def get_redirect_uri(self):
        return self['redirectUri']

    def get_scope(self):
        return ' '.join(self['scope'])


class AuthorizationCodeGrant(grants.AuthorizationCodeGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ('none',)

    def validate_authorization_request(self):
        redirect_uri = super().validate_authorization_request()
        request = self.request
        scope = request.payload.scope
        if not scope:
            raise InvalidScopeError(
                'A scope is required.', redirect_uri=redirect_uri, state=request.payload.state
            )
        try:
            request.mcp_scopes = sorted(expand_scopes(scope_to_list(scope)))
        except ValidationException as e:
            raise InvalidScopeError(
                str(e), redirect_uri=redirect_uri, state=request.payload.state
            ) from None
        request.mcp_resource = check_resource(request, redirect_uri)
        return redirect_uri

    def save_authorization_code(self, code, request):
        McpAuthCode().save(
            {
                'codeHash': hash_secret(code),
                'clientId': request.client.get_client_id(),
                'redirectUri': request.payload.redirect_uri,
                'scope': request.mcp_scopes,
                'resource': request.mcp_resource,
                'grantId': request.mcp_grant_id,
                'userId': request.user['_id'],
                'codeChallenge': request.payload.data['code_challenge'],
                'codeChallengeMethod': request.payload.data['code_challenge_method'],
                'expires': utcnow() + datetime.timedelta(seconds=60),
            }
        )

    def query_authorization_code(self, code, client):
        # Taken, not read: the first use spends a code, even a failed one (a wrong PKCE verifier
        # included) and even when two requests race (RFC 6749 §4.1.2).
        doc = McpAuthCode().collection.find_one_and_delete({'codeHash': hash_secret(code)})
        if doc and doc['clientId'] == client.get_client_id() and doc['expires'] > utcnow():
            return AuthorizationCode(doc)
        return None

    def delete_authorization_code(self, authorization_code):
        pass  # already taken by query_authorization_code

    def authenticate_user(self, authorization_code):
        return User().load(authorization_code['userId'], force=True)

    def validate_token_request(self):
        super().validate_token_request()
        request = self.request
        code = request.authorization_code
        if 'resource' in request.payload.data and check_resource(request) != code['resource']:
            raise InvalidTargetError('resource does not match the authorization request.')
        request.mcp_resource = code['resource']
        request.mcp_grant_id = code['grantId']
        # Each code starts a chain: its tokens and every refresh of them. One grant (consent) can
        # hold several, e.g. after the client signs in again for more scopes.
        request.mcp_chain_id = ObjectId()
        request.mcp_chain_started = utcnow()


class RefreshToken(dict):
    def get_scope(self):
        return ' '.join(self['scope'])

    def get_client_id(self):
        return self['clientId']

    def check_client(self, client):
        return client.get_client_id() == self['clientId']

    def is_expired(self):
        return self['expires'] <= utcnow()

    def is_revoked(self):
        return False


class RefreshTokenGrant(grants.RefreshTokenGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ('none',)
    INCLUDE_NEW_REFRESH_TOKEN = True

    def authenticate_refresh_token(self, refresh_token):
        live = {'tokenHash': hash_secret(refresh_token), 'expires': {'$gt': utcnow()}}
        # Spent atomically on first use, so two racing refreshes cannot both succeed and fork
        # the chain past reuse detection (D5).
        doc = McpRefreshToken().collection.find_one_and_update(
            {**live, 'spent': False}, {'$set': {'spent': True}}
        )
        if doc is None:
            spent = McpRefreshToken().findOne(live)
            if spent:
                # A spent token presented again: one of the two holders is not the client (D5).
                revoke_grants([spent['grantId']])
                audit(
                    'refresh_reuse',
                    grantId=spent['grantId'],
                    userId=spent['userId'],
                    clientId=spent['clientId'],
                )
            return None
        request = self.request
        if 'resource' in request.payload.data and check_resource(request) != doc['resource']:
            raise InvalidTargetError('resource does not match the grant.')
        request.mcp_resource = doc['resource']
        request.mcp_grant_id = doc['grantId']
        # A token from before chains (P4) starts one now, rather than failing after it is spent.
        request.mcp_chain_id = doc.get('chainId') or ObjectId()
        request.mcp_chain_started = doc['chainStarted']
        return RefreshToken(doc)

    def authenticate_user(self, refresh_token):
        user = User().load(refresh_token['userId'], force=True)
        try:
            if user is None:
                raise AccessException('User no longer exists.')
            User().verifyLogin(user)
            if admin_refused(user):
                raise AccessException('Administrators cannot use MCP clients here (D20).')
        except AccessException as e:
            # Core never checks status per request; this is where a disabled user stops (D16).
            revoke_grants([refresh_token['grantId']])
            audit(
                'refresh_refused',
                grantId=refresh_token['grantId'],
                userId=refresh_token['userId'],
                clientId=refresh_token['clientId'],
                reason=str(e),
            )
            raise InvalidGrantError('The user can no longer sign in.') from None
        return user

    def revoke_old_credential(self, refresh_token):
        pass  # already spent by authenticate_refresh_token


# --- grant and token lifecycle -------------------------------------------------------------------


def revoke_grant_tokens(grantIds):
    """Delete every access and refresh token issued under these grants; the consent stays."""
    Token().removeWithQuery({'mcp.grantId': {'$in': grantIds}})
    McpRefreshToken().removeWithQuery({'grantId': {'$in': grantIds}})


def revoke_grants(grantIds):
    """Delete grants: their consent and every token issued under them (D7).

    The grants go first, so a token request racing this either finds its grant gone
    (``save_token``) or has its tokens swept here.
    """
    McpGrant().removeWithQuery({'_id': {'$in': grantIds}})
    revoke_grant_tokens(grantIds)


def record_grant(user, client, resource, scopes):
    """Remember consent for (user, client, resource), widening its scopes. Returns the grant.

    One upsert, so two first consents racing each other land on the same grant.
    """
    now = utcnow()
    return McpGrant().collection.find_one_and_update(
        {'userId': user['_id'], 'clientId': client.get_client_id(), 'resource': resource},
        {
            '$addToSet': {'scope': {'$each': list(scopes)}},
            '$set': {'clientName': client.name, 'updated': now},
            '$setOnInsert': {'created': now},
        },
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )


def make_token(
    grant_type,
    client,
    user=None,
    scope=None,
    expires_in=None,
    include_refresh_token=True,
    request=None,
):
    token = {
        'token_type': 'Bearer',
        'expires_in': Setting().get(PluginSettings.ACCESS_TOKEN_LIFETIME),
        'scope': scope or '',
    }
    if include_refresh_token:
        token['refresh_token'] = secrets.token_urlsafe(48)
    return token


class Server(AuthorizationServer):
    # authlib 1.10 holds an anonymous user's request error until after sign-in (RFC 9700
    # §4.11.2); /authorize still raises it at once, so the redirect goes out right away (R15).
    defer_anonymous_errors = False

    def query_client(self, client_id):
        return query_client(client_id)

    def validate_requested_scope(self, scope):
        pass  # validated against the registry by AuthorizationCodeGrant (D3)

    def save_token(self, token, request):
        """Mint the Girder token behind the access token (D2) and store the refresh token."""
        now = utcnow()
        # The deployment may have changed since consent. invalid_grant, because the code or
        # refresh token is spent by now, and it is what clients answer by signing in again.
        if request.mcp_resource not in resource_servers():
            raise InvalidGrantError('This MCP server is no longer served here. Sign in again.')
        try:
            scopes = sorted(expand_scopes(scope_to_list(token['scope'])))
        except ValidationException:
            raise InvalidGrantError(
                'A granted scope is no longer offered. Sign in again.'
            ) from None
        lifetime = Setting().get(PluginSettings.ACCESS_TOKEN_LIFETIME)
        access = Token().createToken(request.user, days=lifetime / 86400, scope=scopes)
        access['mcp'] = {
            'clientId': request.client.get_client_id(),
            'resource': request.mcp_resource,
            'grantId': request.mcp_grant_id,
            'chainId': request.mcp_chain_id,
        }
        Token().save(access)
        token['access_token'] = access['_id']
        token['scope'] = ' '.join(scopes)

        if 'refresh_token' in token:
            sliding = datetime.timedelta(days=Setting().get(PluginSettings.REFRESH_TOKEN_LIFETIME))
            cap = datetime.timedelta(days=Setting().get(PluginSettings.REFRESH_TOKEN_MAX_LIFETIME))
            McpRefreshToken().save(
                {
                    'tokenHash': hash_secret(token['refresh_token']),
                    'grantId': request.mcp_grant_id,
                    'userId': request.user['_id'],
                    'clientId': request.client.get_client_id(),
                    'resource': request.mcp_resource,
                    'scope': scopes,
                    'chainId': request.mcp_chain_id,
                    'chainStarted': request.mcp_chain_started,
                    'created': now,
                    'expires': min(now + sliding, request.mcp_chain_started + cap),
                    'spent': False,
                }
            )
        # Checked after saving: a code or refresh token that outlived its grant must not start
        # a chain the user can no longer see or revoke.
        result = McpGrant().update({'_id': request.mcp_grant_id}, {'$set': {'lastUsed': now}})
        if not result.matched_count:
            revoke_grant_tokens([request.mcp_grant_id])
            raise InvalidGrantError('The grant has been revoked.')

    def create_oauth2_request(self, request):
        if isinstance(request, OAuth2Request):
            return request
        return GirderOAuth2Request(*request)

    def create_json_request(self, request):
        method, url, body, headers = request
        json_request = JsonRequest(method, url, headers)
        json_request.payload = BasicOAuth2Payload(body or {})
        return json_request

    def handle_response(self, status, body, headers):
        return Response(status, body, headers)

    def send_signal(self, name, *args, **kwargs):
        pass


# --- revocation and registration -----------------------------------------------------------------


class AccessTokenRef(dict):
    def check_client(self, client):
        return self['mcp']['clientId'] == client.get_client_id()


class Revocation(RevocationEndpoint):
    CLIENT_AUTH_METHODS = ('none',)

    def query_token(self, token_string, token_type_hint):
        if token_type_hint != 'refresh_token':
            access = Token().findOne({'_id': token_string, 'mcp': {'$exists': True}})
            if access:
                return AccessTokenRef(access)
        refresh = McpRefreshToken().findOne({'tokenHash': hash_secret(token_string)})
        return RefreshToken(refresh) if refresh else None

    def revoke_token(self, token, request):
        # Either kind ends its chain (RFC 7009 §2.1), and only that: a client that signed in again
        # revokes its old tokens, which must not take the new ones with them (seen in P4).
        ref = token.get('mcp', token)
        # A token from before chains has none: None matches the grant's other such tokens, never
        # a chain started since.
        query = {'grantId': ref['grantId'], 'chainId': ref.get('chainId')}
        Token().removeWithQuery({f'mcp.{k}': v for k, v in query.items()})
        McpRefreshToken().removeWithQuery(query)
        audit(
            'token_revoke',
            grantId=ref['grantId'],
            chainId=ref.get('chainId'),
            userId=token['userId'],
            clientId=ref['clientId'],
        )


class Registration(ClientRegistrationEndpoint):
    def authenticate_token(self, request):
        return True  # open registration, bounded by the caps in rest.register (D13)

    def get_server_metadata(self):
        return build_metadata(get_issuer())

    def generate_client_info(self, request, client_metadata):
        # Public clients only (D6): no secret at all. A "client_secret": null fails the TypeScript
        # SDK's schema (the MCP Inspector), and RFC 7591 needs the expiry only with a secret.
        return {
            'client_id': self.generate_client_id(request),
            'client_id_issued_at': int(time.time()),
        }

    def save_client(self, client_info, client_metadata, request):
        uris = client_metadata.get('redirect_uris')
        if not uris:
            raise InvalidRedirectURIError('redirect_uris is required.')
        for uri in uris:
            if not is_secure_or_loopback(uri):
                raise InvalidRedirectURIError('Redirect URIs must be https or loopback: %s' % uri)
        doc = McpClient().save(
            {
                'clientId': client_info['client_id'],
                'source': 'dcr',
                'metadata': {
                    **client_metadata,
                    'client_id': client_info['client_id'],
                    'client_name': cimd.client_name(client_metadata.get('client_name')),
                },
                'created': utcnow(),
            }
        )
        audit(
            'client_register',
            clientId=doc['clientId'],
            clientName=doc['metadata']['client_name'],
            redirectUriCount=len(uris),  # not the URIs: an anonymous caller chooses how many
        )
        return Client(doc)


class Issuer(IssuerParameter):
    def get_issuer(self):
        return get_issuer()


def build_server():
    server = Server()
    server.register_grant(AuthorizationCodeGrant, [S256CodeChallenge()])
    server.register_grant(RefreshTokenGrant)
    server.register_endpoint(Revocation)
    server.register_endpoint(Registration)
    server.register_extension(Issuer())
    server.register_token_generator('default', make_token)
    return server
