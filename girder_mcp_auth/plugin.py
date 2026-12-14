import logging

from girder import events
from girder.models.setting import Setting
from girder.models.token import Token
from girder.plugin import GirderPlugin, getPlugin
from girder_oauth.rest import OAuth
from girder_oauth.settings import PluginSettings as OAuthSettings

from . import flow, metadata, rest
from .models import ALL_MODELS, McpAuthCode, McpAuthRequest, McpGrant, McpRefreshToken
from .scopes import _registerCoreScopes
from .settings import PluginSettings, api_url, get_issuer

logger = logging.getLogger(__name__)


def check_continue_allowlist():
    """Log an error unless the OAuth plugin may redirect back to ``/continue`` (mcp-auth D8).

    Returns True when the deployment is configured correctly.
    """
    if not Setting().get(PluginSettings.ENABLED):
        return True
    issuer = get_issuer()
    if not issuer:
        logger.error(
            'mcp_auth is enabled but has no issuer: set %s, or core.server_root.',
            PluginSettings.ISSUER,
        )
        return False
    prefix = f'{api_url(issuer)}/continue'
    allowed = Setting().get(OAuthSettings.ALLOWED_REDIRECTS)
    if not allowed:
        # Our flow would work, but every other OAuth redirect on the deployment stays open.
        logger.error(
            '%s is empty, so OAuth logins accept any redirect target. Add %s to it, and the '
            'prefixes your other clients use.',
            OAuthSettings.ALLOWED_REDIRECTS,
            prefix,
        )
        return False
    # The OAuth plugin's own matcher, so this check means exactly what its check will.
    if not any(OAuth._redirectIsAllowed(f'{prefix}/requestId', entry) for entry in allowed):
        logger.error(
            'MCP logins through an OAuth provider will be refused: add %s to %s.',
            prefix,
            OAuthSettings.ALLOWED_REDIRECTS,
        )
        return False
    return True


def remove_user_data(event):
    """``model.user.remove``: core deletes the user's tokens; this deletes the rest (D16)."""
    query = {'userId': event.info['_id']}
    for model in (McpGrant, McpRefreshToken, McpAuthCode, McpAuthRequest):
        model().removeWithQuery(query)


class McpAuthPlugin(GirderPlugin):
    DISPLAY_NAME = 'MCP Authorization'

    def load(self, info):
        getPlugin('oauth').load(info)

        for model in ALL_MODELS:
            model()
        # Revoking a grant deletes its access tokens by this field (mcp-auth D2).
        Token().ensureIndex(('mcp.grantId', {'sparse': True}))

        _registerCoreScopes()

        info['apiRoot'].mcp_auth = rest.McpAuth()
        info['serverRoot'].mount(
            metadata.AuthorizationServerMetadata(), metadata.WELL_KNOWN_PATH, metadata.MOUNT_CONFIG
        )

        events.bind('oauth.auth_callback.after', 'mcp_auth', flow.on_oauth_callback)
        events.bind('model.user.remove', 'mcp_auth', remove_user_data)

        check_continue_allowlist()
