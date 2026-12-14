"""Client ID Metadata Documents: fetch, validate and cache (mcp-auth D13).

A URL ``client_id`` makes this server fetch an attacker-chosen URL, so the fetch is guarded:
https only, every resolved address must be globally routable, the connection goes to the vetted
address (no second DNS lookup), no redirects, a short timeout and a size cap.
"""

import datetime
import http.client
import ipaddress
import json
import socket
import ssl
from urllib.parse import urlsplit

from .models import McpClient
from .uri import is_secure_or_loopback

TIMEOUT = 5
MAX_BYTES = 64 * 1024
CACHE_FOR = datetime.timedelta(hours=1)
#: A stale document still serves this long when a refetch fails.
STALE_GRACE = datetime.timedelta(days=1)


class CimdError(Exception):
    pass


def is_cimd_client_id(client_id):
    parts = urlsplit(client_id)
    return parts.scheme == 'https' and bool(parts.hostname) and parts.path not in ('', '/')


def _vetted_address(host, port):
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as e:
        raise CimdError('Cannot resolve %s: %s' % (host, e)) from None
    addresses = {info[4][0] for info in infos}
    for address in addresses:
        if not ipaddress.ip_address(address.split('%')[0]).is_global:
            raise CimdError('%s resolves to a non-public address' % host)
    return min(addresses)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to a pre-resolved address while verifying the certificate for ``host``."""

    def __init__(self, host, address, port, **kwargs):
        super().__init__(host, port, context=ssl.create_default_context(), **kwargs)
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch_document(url):
    """GET a client metadata document and parse it as JSON."""
    parts = urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname:
        raise CimdError('Client metadata must be served over https')
    port = parts.port or 443
    address = _vetted_address(parts.hostname, port)
    conn = _PinnedHTTPSConnection(parts.hostname, address, port, timeout=TIMEOUT)
    path = parts.path + ('?' + parts.query if parts.query else '')
    try:
        conn.request('GET', path, headers={'Accept': 'application/json'})
        resp = conn.getresponse()
        if resp.status != 200:
            raise CimdError('Client metadata fetch returned HTTP %d' % resp.status)
        body = resp.read(MAX_BYTES + 1)
    except (OSError, http.client.HTTPException) as e:
        raise CimdError('Client metadata fetch failed: %s' % e) from None
    finally:
        conn.close()
    if len(body) > MAX_BYTES:
        raise CimdError('Client metadata document is too large')
    try:
        return json.loads(body)
    except ValueError:
        raise CimdError('Client metadata is not JSON') from None


def validate_document(url, doc):
    """Check a fetched document against the CIMD rules this server relies on; return metadata."""
    if not isinstance(doc, dict):
        raise CimdError('Client metadata must be a JSON object')
    if doc.get('client_id') != url:
        raise CimdError('client_id in the document does not match its URL')
    uris = doc.get('redirect_uris')
    if not isinstance(uris, list) or not uris or not all(isinstance(u, str) for u in uris):
        raise CimdError('Client metadata needs redirect_uris')
    for uri in uris:
        if not is_secure_or_loopback(uri):
            raise CimdError('Redirect URI must be https or loopback: %s' % uri)
    method = doc.get('token_endpoint_auth_method', 'none')
    if method != 'none':
        raise CimdError('Only public clients are supported (token_endpoint_auth_method "none")')
    name = doc.get('client_name')
    return {
        'client_id': url,
        'client_name': name if isinstance(name, str) and name.strip() else None,
        'client_uri': doc.get('client_uri') if isinstance(doc.get('client_uri'), str) else None,
        'redirect_uris': uris,
        'grant_types': doc.get('grant_types'),
        'response_types': doc.get('response_types'),
        'token_endpoint_auth_method': 'none',
    }


def load_client(url):
    """Return the cached or freshly fetched ``McpClient`` document for a CIMD ``client_id``.

    Raises ``CimdError`` when no usable document is available.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    cached = McpClient().findOne({'clientId': url, 'source': 'cimd'})
    if cached and cached['refreshAt'] > now:
        return cached
    try:
        metadata = validate_document(url, fetch_document(url))
    except CimdError:
        if cached and cached['refreshAt'] + STALE_GRACE > now:
            return cached
        raise
    client = cached or {'clientId': url, 'source': 'cimd', 'created': now}
    client.update(metadata=metadata, fetched=now, refreshAt=now + CACHE_FOR)
    return McpClient().save(client)
