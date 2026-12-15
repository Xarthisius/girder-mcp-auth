"""A minimal MCP server for any Girder running the mcp_auth plugin: who am I, and my folders.

Register its URL in the Girder's ``mcp_auth.resource_servers`` first, then::

    pip install 'girder-mcp-auth[resource]'
    GIRDER_URL=https://girder.example.org MCP_URL=http://localhost:8000/mcp \\
        python examples/whoami_server.py

Nothing here is project-specific: it calls core Girder endpoints that accept narrow scopes.

Optional: ``GIRDER_API_URL`` to reach Girder's API somewhere other than ``$GIRDER_URL/api/v1``
(in a cluster, ``http://girder:8080/api/v1``); ``HOST`` to listen on (default 127.0.0.1).
"""

import os
from urllib.parse import urlsplit

from mcp.server.auth.middleware.auth_context import get_access_token

from girder_mcp_auth.resource import GirderMCPServer

MCP_URL = os.environ['MCP_URL']

mcp = GirderMCPServer(
    'Girder example',
    girder_url=os.environ['GIRDER_URL'],
    resource_url=MCP_URL,
    scopes=['core.user_info.read'],
    api_url=os.environ.get('GIRDER_API_URL'),
)


@mcp.tool()
def whoami() -> dict:
    """The Girder user this connection acts as."""
    user = mcp.girder().get('user/me')
    return {
        'login': user['login'],
        'name': f'{user["firstName"]} {user["lastName"]}',
        'email': user['email'],
    }


# Needs more than sign-in asked for: the first call asks the user for it.
@mcp.tool(scopes=['core.data.read'])
def list_my_folders() -> list[dict]:
    """The top-level folders in your Girder account."""
    userId = get_access_token().subject  # the token names its user: no user/me round trip
    return [
        {'id': folder['_id'], 'name': folder['name'], 'public': folder['public']}
        for folder in mcp.girder().listFolder(userId, 'user')
    ]


if __name__ == '__main__':
    url = urlsplit(MCP_URL)
    mcp.run(
        'streamable-http',
        host=os.environ.get('HOST', '127.0.0.1'),
        port=url.port or 8000,
        streamable_http_path=url.path or '/',
    )
