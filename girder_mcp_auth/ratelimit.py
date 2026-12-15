"""Who the client is: per-IP limits on the unauthenticated endpoints that create state (R6,
R7), and audit events that record the same address."""

import datetime
import ipaddress
import time

import cherrypy
from girder import auditLogger
from girder.models.setting import Setting
from pymongo import ReturnDocument

from .models import McpRateCount
from .settings import PluginSettings

WINDOW = 3600

#: Parameters of our endpoints that hold secrets (codes, PKCE verifiers, tokens).
SECRET_PARAMS = {'code', 'code_verifier', 'refresh_token', 'token'}


def client_address(forwarded, peer, proxies):
    """The client's address, as the outermost of ``proxies`` trusted proxies saw it.

    Each proxy appends the address it received from to ``X-Forwarded-For``, so counting
    ``proxies`` entries in from the right of ``forwarded + [peer]`` skips the proxies' own and
    lands on one no client can forge. Not Girder's ``remote.ip``: that is the *leftmost* entry,
    which a client sets at will.
    """
    chain = [a.strip() for a in forwarded.split(',') if a.strip()] if forwarded else []
    chain.append(peer)
    return chain[max(len(chain) - 1 - proxies, 0)]


def _bucket(address):
    """The unit a limit counts: an IPv6 client usually has a whole /64 to pick addresses from."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address
    if ip.version == 6:
        return str(ipaddress.ip_network(f'{ip}/64', strict=False))
    return str(ip)


def request_address():
    request = cherrypy.request
    return client_address(
        request.headers.get('X-Forwarded-For'),
        # The socket peer, from Girder's ASGI bridge; remote.ip is already the leftmost
        # X-Forwarded-For entry, so only a fallback (pytest-girder's requests have no environ).
        getattr(request, 'wsgi_environ', {}).get('REMOTE_ADDR') or request.remote.ip,
        Setting().get(PluginSettings.PROXY_COUNT),
    )


def audit(event, **details):
    """Log ``mcp_auth.<event>`` to Girder's audit log; ``details`` must be storable in MongoDB.

    The bundled ``audit_logs`` plugin stores it with time, user and Girder's ``remote.ip``, which
    a client can forge, so ``clientAddress`` adds the address the limits count. Without that
    plugin events go nowhere.
    """
    details['clientAddress'] = request_address()
    auditLogger.info(f'mcp_auth.{event}', extra={'details': details})


def mask_secrets(record):
    """A filter on Girder's audit logger: mask secrets in the record of each request to our
    endpoints.

    The ``audit_logs`` plugin stores every request's parameters, unredacted in Girder 5.0.27.
    A filter rather than ``@disableAuditLog``: failed attempts keep their record, and so does a
    request Girder refuses before our handler runs (a repeated parameter).
    """
    if record.msg == 'rest.request' and record.details['route'][:1] == ('mcp_auth',):
        details = record.details
        params = {k: '***' if k in SECRET_PARAMS else v for k, v in details['params'].items()}
        record.details = {**details, 'params': params}
    return True


def proxy_problem():
    """Why this (admin's) request suggests ``mcp_auth.proxy_count`` is wrong, or None.

    Too few ``X-Forwarded-For`` entries: the proxy sets none, so every client would share its
    address and one could exhaust a limit for all. Entries but no proxy configured: every client
    would share the proxy's address.
    """
    forwarded = cherrypy.request.headers.get('X-Forwarded-For')
    entries = len([a for a in forwarded.split(',') if a.strip()]) if forwarded else 0
    proxies = Setting().get(PluginSettings.PROXY_COUNT)
    if entries < proxies:
        return (
            'Requests reach Girder with %d X-Forwarded-For address(es), but %s says %d '
            'proxies are in front of it: the rate limits cannot tell clients apart. Make the '
            'proxy set X-Forwarded-For, or lower %s.'
            % (entries, PluginSettings.PROXY_COUNT, proxies, PluginSettings.PROXY_COUNT)
        )
    if entries and not proxies:
        return (
            'Requests reach Girder through a proxy (they carry X-Forwarded-For), but %s is 0: '
            'the rate limits see every client as the proxy. Set it to the number of proxies.'
            % PluginSettings.PROXY_COUNT
        )
    return None


def over_limit(name, limit):
    """Count this request against ``name``; True once this client made more than ``limit``
    this hour.

    A ``limit`` of 0 turns the limit off. Fixed hourly windows: simple, and a burst across a
    window boundary can reach twice the limit, which is fine for what these bound.
    """
    if not limit:
        return False
    window = int(time.time()) // WINDOW
    doc = McpRateCount().collection.find_one_and_update(
        {'_id': f'{name}:{_bucket(request_address())}:{window}'},
        {
            '$inc': {'count': 1},
            '$setOnInsert': {
                'expires': datetime.datetime.fromtimestamp((window + 1) * WINDOW, datetime.UTC)
            },
        },
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    # One event per client and window; the request log already has each refused request.
    if doc['count'] == limit + 1:
        audit('rate_limit', endpoint=name, limit=limit)
    return doc['count'] > limit


def retry_after():
    """Seconds until the current window ends."""
    return WINDOW - int(time.time()) % WINDOW
