"""URL rules shared by the plugin and the resource library. Must not import Girder."""

from urllib.parse import urlsplit

LOOPBACK_HOSTS = frozenset({'localhost', '127.0.0.1', '::1'})


def canonical_resource(url):
    """Return the RFC 8707 canonical form of an MCP server URL (mcp-auth D18).

    Lowercase scheme and host, no trailing slash, no query or fragment. Raises ``ValueError``
    for anything that cannot be a resource identifier.
    """
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ('http', 'https') or not parts.hostname:
        raise ValueError(f'Not an absolute http(s) URL: {url!r}')
    if parts.query or parts.fragment:
        raise ValueError(f'A resource URL has no query or fragment: {url!r}')
    if parts.username or parts.password:
        raise ValueError(f'A resource URL has no credentials: {url!r}')
    netloc = parts.netloc.lower()
    return f'{parts.scheme.lower()}://{netloc}{parts.path.rstrip("/")}'


def canonical_origin(url):
    """Return ``scheme://host[:port]`` of an absolute http(s) URL, lowercased."""
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ('http', 'https') or not parts.hostname:
        raise ValueError(f'Not an absolute http(s) URL: {url!r}')
    return f'{parts.scheme.lower()}://{parts.netloc.lower()}'


def is_secure_or_loopback(url):
    """True for https URLs, and for plain http only on a loopback host (local development)."""
    parts = urlsplit(url)
    if parts.scheme.lower() == 'https':
        return True
    return parts.scheme.lower() == 'http' and parts.hostname in LOOPBACK_HOSTS
