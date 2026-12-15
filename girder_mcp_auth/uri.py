"""URL rules shared by the plugin and the resource library. Must not import Girder."""

from urllib.parse import urlsplit

LOOPBACK_HOSTS = frozenset({'localhost', '127.0.0.1', '::1'})


def canonical_resource(url):
    """Return the RFC 8707 canonical form of an MCP server URL (mcp-auth D18).

    The canonical origin (lowercase scheme and host, no default port) and the path without a
    trailing slash; no query or fragment. Raises ``ValueError``
    for anything that cannot be a resource identifier.
    """
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ('http', 'https') or not parts.hostname:
        raise ValueError(f'Not an absolute http(s) URL: {url!r}')
    if parts.query or parts.fragment:
        raise ValueError(f'A resource URL has no query or fragment: {url!r}')
    if parts.username or parts.password:
        raise ValueError(f'A resource URL has no credentials: {url!r}')
    return canonical_origin(url) + parts.path.rstrip('/')


DEFAULT_PORTS = {'http': 80, 'https': 443}


def canonical_origin(url):
    """Return ``scheme://host[:port]`` of an absolute http(s) URL: lowercased, without
    credentials, path or a default port, so every spelling of one origin compares equal."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS or not parts.hostname:
        raise ValueError(f'Not an absolute http(s) URL: {url!r}')
    host = f'[{parts.hostname}]' if ':' in parts.hostname else parts.hostname
    port = '' if parts.port in (None, DEFAULT_PORTS[scheme]) else f':{parts.port}'
    return f'{scheme}://{host}{port}'


def is_secure_or_loopback(url):
    """True for https URLs, and for plain http only on a loopback host (local development)."""
    parts = urlsplit(url)
    if parts.scheme.lower() == 'https':
        return True
    return parts.scheme.lower() == 'http' and parts.hostname in LOOPBACK_HOSTS
