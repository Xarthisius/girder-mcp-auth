import logging
from pathlib import Path

from girder import auditLogger, events
from girder.models.token import Token
from girder.plugin import GirderPlugin, getPlugin, registerPluginStaticContent

from . import flow, metadata, ratelimit, rest
from .models import ALL_MODELS, McpAuthCode, McpAuthRequest, McpGrant, McpRefreshToken
from .scopes import _registerCoreScopes
from .settings import continue_allowlist_problem

logger = logging.getLogger(__name__)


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
        auditLogger.addFilter(ratelimit.mask_secrets)  # once: the same function is not re-added

        # The grants tab and the admin page (P5). The bundle is built from web_client/.
        registerPluginStaticContent(
            plugin='mcp_auth',
            css=[],
            js=['/girder-plugin-mcp-auth.umd.cjs'],
            staticDir=Path(__file__).parent / 'web_client' / 'dist',
            tree=info['serverRoot'],
        )

        if problem := continue_allowlist_problem():
            logger.error(problem)
