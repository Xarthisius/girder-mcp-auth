import re

from girder.exceptions import ValidationException
from girder.models.setting import Setting
from girder.settings import SettingKey
from girder.utility import setting_utilities
from girder_oauth.rest import OAuth
from girder_oauth.settings import PluginSettings as OAuthSettings

from . import cimd
from .uri import canonical_origin, canonical_resource, is_secure_or_loopback


class PluginSettings:
    ENABLED = 'mcp_auth.enabled'
    #: Overrides the issuer derived from ``core.server_root``; a bare origin.
    ISSUER = 'mcp_auth.issuer'
    #: Seconds (mcp-auth D5).
    ACCESS_TOKEN_LIFETIME = 'mcp_auth.access_token_lifetime'
    #: Days; each refresh extends the grant by this much ...
    REFRESH_TOKEN_LIFETIME = 'mcp_auth.refresh_token_lifetime'
    #: ... up to this many days after the grant was first issued.
    REFRESH_TOKEN_MAX_LIFETIME = 'mcp_auth.refresh_token_max_lifetime'
    DCR_ENABLED = 'mcp_auth.dcr_enabled'
    DCR_MAX_CLIENTS = 'mcp_auth.dcr_max_clients'
    #: Registrations per client IP per hour; 0 for no limit (R7).
    DCR_RATE_LIMIT = 'mcp_auth.dcr_rate_limit'
    #: Sign-ins started per client IP per hour; 0 for no limit (R6).
    AUTHORIZE_RATE_LIMIT = 'mcp_auth.authorize_rate_limit'
    #: Proxies in front of Girder, each appending to X-Forwarded-For: how the rate limits find
    #: the client's address (``ratelimit.client_address``).
    PROXY_COUNT = 'mcp_auth.proxy_count'
    #: Offer ``core.data.own`` (ACL changes) to MCP clients (mcp-auth D3).
    ALLOW_DATA_OWN = 'mcp_auth.allow_data_own'
    #: Let site administrators connect MCP clients (mcp-auth D20).
    ALLOW_ADMINS = 'mcp_auth.allow_admins'
    #: ``[{"url": ..., "name": ...}]``: the MCP servers tokens may be issued for (D15, D18).
    RESOURCE_SERVERS = 'mcp_auth.resource_servers'
    #: Hosts clients may come from: ``claude.ai`` that host, ``*.example.org`` its subdomains.
    #: Empty: any client. Otherwise also closes DCR (mcp-auth D25).
    CLIENT_HOSTS = 'mcp_auth.client_hosts'


#: A host, or ``*.`` and a host; lowercase, as the validator stores it.
_CLIENT_HOST = re.compile(r'(\*\.)?([a-z0-9-]+\.)*[a-z0-9-]+')


@setting_utilities.default(PluginSettings.ENABLED)
def _defaultEnabled():
    return False


@setting_utilities.default(PluginSettings.ISSUER)
def _defaultIssuer():
    return ''


@setting_utilities.default(PluginSettings.ACCESS_TOKEN_LIFETIME)
def _defaultAccessTokenLifetime():
    return 3600


@setting_utilities.default(PluginSettings.REFRESH_TOKEN_LIFETIME)
def _defaultRefreshTokenLifetime():
    return 30


@setting_utilities.default(PluginSettings.REFRESH_TOKEN_MAX_LIFETIME)
def _defaultRefreshTokenMaxLifetime():
    return 90


@setting_utilities.default(PluginSettings.DCR_ENABLED)
def _defaultDcrEnabled():
    return True


@setting_utilities.default(PluginSettings.DCR_MAX_CLIENTS)
def _defaultDcrMaxClients():
    return 1000


@setting_utilities.default(PluginSettings.DCR_RATE_LIMIT)
def _defaultDcrRateLimit():
    return 20


@setting_utilities.default(PluginSettings.AUTHORIZE_RATE_LIMIT)
def _defaultAuthorizeRateLimit():
    # Generous: a campus or company behind one address shares it.
    return 300


@setting_utilities.default(PluginSettings.PROXY_COUNT)
def _defaultProxyCount():
    return 1


@setting_utilities.validator(PluginSettings.PROXY_COUNT)
def _validateProxyCount(doc):
    _validateInt(doc, 0, 5)


@setting_utilities.default(PluginSettings.ALLOW_DATA_OWN)
def _defaultAllowDataOwn():
    return False


@setting_utilities.default(PluginSettings.ALLOW_ADMINS)
def _defaultAllowAdmins():
    return False


@setting_utilities.default({PluginSettings.RESOURCE_SERVERS, PluginSettings.CLIENT_HOSTS})
def _defaultEmptyList():
    return []


@setting_utilities.validator(
    {
        PluginSettings.ENABLED,
        PluginSettings.DCR_ENABLED,
        PluginSettings.ALLOW_DATA_OWN,
        PluginSettings.ALLOW_ADMINS,
    }
)
def _validateBoolean(doc):
    if not isinstance(doc['value'], bool):
        raise ValidationException('%s must be a boolean.' % doc['key'], 'value')


def _validateInt(doc, low, high):
    value = doc['value']
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValidationException(
            '%s must be an integer from %d to %d.' % (doc['key'], low, high), 'value'
        )


@setting_utilities.validator(PluginSettings.ISSUER)
def _validateIssuer(doc):
    value = doc['value'].strip()
    if value:
        # A bare origin: nothing beyond it, not even credentials, which canonical_resource refuses.
        try:
            origin = canonical_origin(value)
            bare = canonical_resource(value) == origin
        except ValueError:
            bare = False
        if not bare:
            raise ValidationException(
                'Issuer must be a bare http(s) origin (scheme://host[:port]) with no path.', 'value'
            )
        if not is_secure_or_loopback(origin):
            raise ValidationException('Issuer must use https.', 'value')
        value = origin
    doc['value'] = value


@setting_utilities.validator(PluginSettings.ACCESS_TOKEN_LIFETIME)
def _validateAccessTokenLifetime(doc):
    _validateInt(doc, 60, 86400)


@setting_utilities.validator(PluginSettings.REFRESH_TOKEN_LIFETIME)
def _validateRefreshTokenLifetime(doc):
    _validateInt(doc, 1, 3650)
    if doc['value'] > Setting().get(PluginSettings.REFRESH_TOKEN_MAX_LIFETIME):
        raise ValidationException(
            'Refresh token lifetime cannot exceed the maximum refresh token lifetime.', 'value'
        )


@setting_utilities.validator(PluginSettings.REFRESH_TOKEN_MAX_LIFETIME)
def _validateRefreshTokenMaxLifetime(doc):
    _validateInt(doc, 1, 3650)
    if doc['value'] < Setting().get(PluginSettings.REFRESH_TOKEN_LIFETIME):
        raise ValidationException(
            'Maximum refresh token lifetime cannot be less than the refresh token lifetime.',
            'value',
        )


@setting_utilities.validator(PluginSettings.DCR_MAX_CLIENTS)
def _validateDcrMaxClients(doc):
    _validateInt(doc, 0, 10**6)


@setting_utilities.validator({PluginSettings.DCR_RATE_LIMIT, PluginSettings.AUTHORIZE_RATE_LIMIT})
def _validateRateLimit(doc):
    _validateInt(doc, 0, 10**5)


@setting_utilities.validator(PluginSettings.RESOURCE_SERVERS)
def _validateResourceServers(doc):
    servers = doc['value']
    if not isinstance(servers, list):
        raise ValidationException('Resource servers must be a list.', 'value')
    seen = set()
    result = []
    for server in servers:
        if not isinstance(server, dict) or not isinstance(server.get('url'), str):
            raise ValidationException('Each resource server needs a "url".', 'value')
        name = server.get('name')
        if not isinstance(name, str) or not name.strip():
            raise ValidationException('Each resource server needs a "name".', 'value')
        try:
            url = canonical_resource(server['url'])
        except ValueError as e:
            raise ValidationException(str(e), 'value') from None
        if not is_secure_or_loopback(url):
            raise ValidationException('Resource server URL must use https: %s' % url, 'value')
        if url in seen:
            raise ValidationException('Duplicate resource server: %s' % url, 'value')
        seen.add(url)
        result.append({'url': url, 'name': name.strip()})
    doc['value'] = result


@setting_utilities.validator(PluginSettings.CLIENT_HOSTS)
def _validateClientHosts(doc):
    hosts = doc['value']
    if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
        raise ValidationException('Client hosts must be a list of host names.', 'value')
    result = []
    for host in (h.strip().lower() for h in hosts):
        if not _CLIENT_HOST.fullmatch(host):
            raise ValidationException(
                'Not a host name, nor *. and a host name: %s' % (host or '(empty)'), 'value'
            )
        if host not in result:
            result.append(host)
    doc['value'] = result


def client_allowed(clientId, hosts=None):
    """Whether a client may connect: any while ``mcp_auth.client_hosts`` is empty, else only a
    CIMD client from a listed host (mcp-auth D25): not a DCR client, which has no host, nor one
    whose URL names a port, which no entry does. ``hosts``: the list, if already read.
    """
    if hosts is None:
        hosts = Setting().get(PluginSettings.CLIENT_HOSTS)
    if not hosts:
        return True
    host = cimd.client_host(clientId)
    return host is not None and any(
        host == entry or (entry.startswith('*.') and host.endswith(entry[1:])) for entry in hosts
    )


def dcr_enabled():
    """Registration is open: turned on, and no client allowlist closes it (mcp-auth D25)."""
    return Setting().get(PluginSettings.DCR_ENABLED) and not Setting().get(
        PluginSettings.CLIENT_HOSTS
    )


def get_issuer():
    """The issuer: ``mcp_auth.issuer``, else the origin of ``core.server_root``, else None.

    Always a bare origin (mcp-auth D17), so metadata lives at the host root.
    """
    issuer = Setting().get(PluginSettings.ISSUER)
    if issuer:
        # Canonical again: a value saved by an older validator may keep a default port.
        return canonical_origin(issuer)
    serverRoot = Setting().get(SettingKey.SERVER_ROOT)
    if serverRoot:
        try:
            return canonical_origin(serverRoot)
        except ValueError:
            return None
    return None


def admin_refused(user):
    """True for a site administrator while ``mcp_auth.allow_admins`` is off (mcp-auth D20).

    Girder's access checks pass admins through every ACL, so an admin's narrow token still
    reaches every folder on the deployment.
    """
    return bool(user.get('admin')) and not Setting().get(PluginSettings.ALLOW_ADMINS)


def api_url(issuer):
    """Base URL of this plugin's REST endpoints for an issuer."""
    return f'{issuer}/api/v1/mcp_auth'


def continue_allowlist_problem():
    """Why provider logins cannot return to ``/continue`` (mcp-auth D8), or None if they can.

    Logged at load, and shown on the admin page.
    """
    if not Setting().get(PluginSettings.ENABLED):
        return None
    issuer = get_issuer()
    if not issuer:
        return 'mcp_auth is enabled but has no issuer: set %s, or core.server_root.' % (
            PluginSettings.ISSUER
        )
    prefix = f'{api_url(issuer)}/continue'
    allowed = Setting().get(OAuthSettings.ALLOWED_REDIRECTS)
    if not allowed:
        # Our flow would work, but every other OAuth redirect on the deployment stays open.
        return (
            '%s is empty, so OAuth logins accept any redirect target. Add %s to it, and the '
            'prefixes your other clients use.' % (OAuthSettings.ALLOWED_REDIRECTS, prefix)
        )
    # The OAuth plugin's own matcher, so this check means exactly what its check will.
    if not any(OAuth._redirectIsAllowed(f'{prefix}/requestId', entry) for entry in allowed):
        return 'MCP logins through an OAuth provider will be refused: add %s to %s.' % (
            prefix,
            OAuthSettings.ALLOWED_REDIRECTS,
        )
    return None
