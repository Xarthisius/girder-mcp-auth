"""RFC 8414 authorization server metadata, served at the host root (mcp-auth D17)."""

import json

import cherrypy
from girder.models.setting import Setting

from .scopes import mcp_scopes
from .settings import PluginSettings, api_url, get_issuer

WELL_KNOWN_PATH = '/.well-known/oauth-authorization-server'


def build_metadata(issuer):
    api = api_url(issuer)
    metadata = {
        'issuer': issuer,
        'authorization_endpoint': f'{api}/authorize',
        'token_endpoint': f'{api}/token',
        'revocation_endpoint': f'{api}/revoke',
        'response_types_supported': ['code'],
        'response_modes_supported': ['query'],
        'grant_types_supported': ['authorization_code', 'refresh_token'],
        # Public clients only (D6). claude.ai uses CIMD only when "none" is listed here.
        'token_endpoint_auth_methods_supported': ['none'],
        'revocation_endpoint_auth_methods_supported': ['none'],
        'code_challenge_methods_supported': ['S256'],
        # No offline_access: clients add it when listed, and refresh tokens are issued anyway (D19).
        'scopes_supported': sorted(mcp_scopes()),
        'client_id_metadata_document_supported': True,
        'authorization_response_iss_parameter_supported': True,
    }
    if Setting().get(PluginSettings.DCR_ENABLED):
        metadata['registration_endpoint'] = f'{api}/register'
    return metadata


class AuthorizationServerMetadata:
    """Mounted with CherryPy's MethodDispatcher on ``info['serverRoot']``."""

    exposed = True

    def GET(self):
        issuer = get_issuer()
        if not Setting().get(PluginSettings.ENABLED) or not issuer:
            raise cherrypy.NotFound()
        headers = cherrypy.response.headers
        headers['Content-Type'] = 'application/json'
        # A public document; browser-based clients fetch it cross-origin.
        headers['Access-Control-Allow-Origin'] = '*'
        headers['Cache-Control'] = 'public, max-age=300'
        return json.dumps(build_metadata(issuer)).encode('utf8')

    def OPTIONS(self):
        headers = cherrypy.response.headers
        headers['Access-Control-Allow-Origin'] = '*'
        headers['Access-Control-Allow-Methods'] = 'GET'
        headers['Access-Control-Allow-Headers'] = 'MCP-Protocol-Version'
        return b''


MOUNT_CONFIG = {'/': {'request.dispatch': cherrypy.dispatch.MethodDispatcher()}}
