"""The registry of scopes an MCP client may be granted (mcp-auth D3, D4).

Only registered scopes can ever reach an MCP token. ``core.user_auth`` and every other
session-, admin- or Girder-internal scope are refused at registration, so they cannot.
"""

from dataclasses import dataclass

from girder.constants import TokenScope
from girder.exceptions import ValidationException
from girder.models.setting import Setting

from .settings import PluginSettings


@dataclass(frozen=True)
class McpScope:
    id: str
    name: str
    #: Shown on the consent page.
    description: str
    implies: tuple = ()


_registry = {}

#: Scopes that authenticate a session or exist for Girder's own flows; never for an MCP client.
_FORBIDDEN = frozenset(
    {
        TokenScope.USER_AUTH,
        TokenScope.TEMPORARY_USER_AUTH,
        TokenScope.ANONYMOUS_SESSION,
        TokenScope.EMAIL_VERIFICATION,
    }
)


def _adminScopeIds():
    return TokenScope.scopeIds(admin=True) - TokenScope.scopeIds()


def register_mcp_scope(id, name, description, *, implies=()):
    """Offer a scope to MCP clients. Call from an adopting plugin's ``load()``.

    :param id: the Girder token scope. A new one is also described to Girder
        (``TokenScope.describeScope``), so endpoints can name it in ``@access.*(scope=...)``.
    :param name: short label for the consent page.
    :param description: what granting it lets the client do, in the user's terms.
    :param implies: scope ids granted along with this one; each must already be registered.
    """
    if not id or ' ' in id:
        raise ValueError('A scope id is non-empty and has no spaces: %r' % id)
    if id in _FORBIDDEN or id in _adminScopeIds():
        raise ValueError('%s can never be granted to an MCP client (mcp-auth D3).' % id)
    implies = tuple(implies)
    for implied in implies:
        if implied not in _registry:
            raise ValueError('%s implies unregistered scope %s.' % (id, implied))
    if id not in TokenScope.scopeIds(admin=True):
        TokenScope.describeScope(id, name, description)
    _registry[id] = McpScope(id, name, description, implies)


def _registerCoreScopes():
    register_mcp_scope(
        TokenScope.USER_INFO_READ,
        'Read your profile',
        'See your user information, including private fields such as your email address.',
    )
    register_mcp_scope(
        TokenScope.DATA_READ,
        'Read your data',
        'List and download the folders, items and files you can access.',
    )
    register_mcp_scope(
        TokenScope.DATA_WRITE,
        'Change your data',
        'Create, upload, modify and delete folders, items and files you can write to.',
        implies=(TokenScope.DATA_READ,),
    )
    register_mcp_scope(
        TokenScope.DATA_OWN,
        'Share your data',
        'Change who can access the folders and items you own.',
        implies=(TokenScope.DATA_WRITE,),
    )


def mcp_scopes():
    """The scopes on offer now, by id. ``core.data.own`` only when the deployment allows it."""
    scopes = dict(_registry)
    if not Setting().get(PluginSettings.ALLOW_DATA_OWN):
        scopes.pop(TokenScope.DATA_OWN, None)
    return scopes


def expand_scopes(ids):
    """Validate requested scope ids and close them under ``implies``.

    Girder checks token scopes literally, so a token must carry every implied scope itself.
    Raises ``ValidationException`` for a scope that is not on offer.
    """
    offered = mcp_scopes()
    result = set()
    pending = list(ids)
    while pending:
        scope = pending.pop()
        if scope in result:
            continue
        if scope not in offered:
            raise ValidationException('Scope not available to MCP clients: %s' % scope, 'scope')
        result.add(scope)
        pending.extend(offered[scope].implies)
    return result
