"""Client ID Metadata Documents: fetch, validate and cache (mcp-auth D13).

A URL ``client_id`` makes this server fetch an attacker-chosen URL, so the fetch is guarded:
https only, every resolved address must be globally routable, the connection goes to the vetted
address (no second DNS lookup), no redirects, no proxies, a size cap, and one deadline for the
whole fetch.
"""

import asyncio
import datetime
import ipaddress
import json
import socket
from urllib.parse import urlsplit

import httpx

from .models import McpClient, remove_unused_clients
from .uri import is_secure_or_loopback

#: Seconds for the whole fetch, connect to last byte. A per-read timeout is not enough: a server
#: trickling a byte at a time would hold a Girder worker for hours.
TIMEOUT = 5
MAX_BYTES = 64 * 1024
#: Certificate verification; tests swap in their own CA.
VERIFY = True
CACHE_FOR = datetime.timedelta(hours=1)
#: A stale document still serves this long when a refetch fails.
STALE_GRACE = datetime.timedelta(days=1)


class CimdError(Exception):
    pass


def is_cimd_client_id(client_id):
    parts = urlsplit(client_id)
    return parts.scheme == 'https' and bool(parts.hostname) and parts.path not in ('', '/')


def client_host(client_id):
    """Where a CIMD client's metadata is published: the host, and the port if the URL names one;
    None for any other client ID (a DCR one). Pages show it next to the client's self-chosen name
    (R4), and ``mcp_auth.client_hosts`` lists it (D25).
    """
    if not is_cimd_client_id(client_id):
        return None
    return urlsplit(client_id).netloc.rpartition('@')[2].lower()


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


async def _get(url, address):
    """GET ``url`` from the vetted ``address``. TLS still checks the certificate against the
    URL's host (SNI), so the pinned connection cannot be pointed elsewhere."""
    url = httpx.URL(url)
    headers = {'Host': url.netloc.decode(), 'Accept': 'application/json'}
    async with (
        httpx.AsyncClient(verify=VERIFY, trust_env=False) as client,
        client.stream(
            'GET',
            url.copy_with(host=address),
            headers=headers,
            extensions={'sni_hostname': url.host},
        ) as resp,
    ):
        if resp.status_code != 200:
            raise CimdError('Client metadata fetch returned HTTP %d' % resp.status_code)
        body = b''
        async for chunk in resp.aiter_bytes():
            body += chunk
            if len(body) > MAX_BYTES:
                raise CimdError('Client metadata document is too large')
        return body


def fetch_document(url):
    """GET a client metadata document and parse it as JSON."""
    parts = urlsplit(url)
    if parts.scheme != 'https' or not parts.hostname:
        raise CimdError('Client metadata must be served over https')
    address = _vetted_address(parts.hostname, parts.port or 443)
    try:
        # Girder runs each request on its own thread, with no event loop of its own.
        body = asyncio.run(asyncio.wait_for(_get(url, address), TIMEOUT))
    except TimeoutError:
        raise CimdError('Client metadata fetch timed out') from None
    except httpx.HTTPError as e:
        raise CimdError('Client metadata fetch failed: %s' % e) from None
    try:
        return json.loads(body)
    except ValueError:
        raise CimdError('Client metadata is not JSON') from None


def client_name(value):
    """A client's self-chosen name, for pages and the audit log; None unless a short string.

    Both CIMD documents and DCR registrations come from anyone, and nothing else checks it.
    """
    return value if isinstance(value, str) and value.strip() and len(value) <= 100 else None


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
    return {
        'client_id': url,
        'client_name': client_name(doc.get('client_name')),
        'client_uri': doc.get('client_uri') if isinstance(doc.get('client_uri'), str) else None,
        'redirect_uris': uris,
        'grant_types': doc.get('grant_types'),
        'response_types': doc.get('response_types'),
        'token_endpoint_auth_method': 'none',
    }


def load_client(url, fetch_unknown=True):
    """Return the cached or freshly fetched ``McpClient`` document for a CIMD ``client_id``.

    With ``fetch_unknown=False``, a URL not cached yet is refused instead of fetched; a cached
    one is still refreshed as usual. Raises ``CimdError`` when no usable document is available.
    """
    now = datetime.datetime.now(datetime.UTC)
    cached = McpClient().findOne({'clientId': url, 'source': 'cimd'})
    if not cached and not fetch_unknown:
        raise CimdError('Unknown client. Sign in again.')
    if cached and cached['refreshAt'] > now:
        return cached
    try:
        metadata = validate_document(url, fetch_document(url))
    except CimdError:
        if cached and cached['refreshAt'] + STALE_GRACE > now:
            return cached
        raise
    if not cached:
        remove_unused_clients()
    client = cached or {'clientId': url, 'source': 'cimd', 'created': now}
    client.update(metadata=metadata, fetched=now, refreshAt=now + CACHE_FOR)
    return McpClient().save(client)
