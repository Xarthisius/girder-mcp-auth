import datetime

from girder.api import access
from girder.api.describe import Description, autoDescribeRoute
from girder.api.rest import Resource, getCurrentToken, setResponseHeader
from girder.models.setting import Setting
from girder.models.user import User

from .settings import PluginSettings, get_issuer

INACTIVE = {'active': False}


class McpAuth(Resource):
    def __init__(self):
        super().__init__()
        self.resourceName = 'mcp_auth'
        self.route('GET', ('introspect',), self.introspect)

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
    def introspect(self):
        setResponseHeader('Cache-Control', 'no-store')
        if not Setting().get(PluginSettings.ENABLED):
            return INACTIVE
        # The resource server sends the token as a header; getCurrentToken never reads cookies
        # here, and it returns the token whatever this endpoint's scopes are.
        token = getCurrentToken()
        if not token or 'mcp' not in token or 'userId' not in token:
            return INACTIVE
        # Token().load does not check expiry, and the TTL monitor deletes lazily.
        if token['expires'] <= datetime.datetime.now(datetime.timezone.utc):
            return INACTIVE
        # Core does not check user status per request; a disabled user's token stops here.
        user = User().load(token['userId'], force=True, fields=['status'])
        if not user or user.get('status', 'enabled') != 'enabled':
            return INACTIVE
        mcp = token['mcp']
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
