"""Security events, sent to Girder's audit log.

The bundled ``audit_logs`` plugin stores each one with its time, IP and current user; without it
they go nowhere. Its IP is Girder's ``remote.ip``, which a client can forge, so each event also
carries ``clientAddress``, the address the rate limits count (``ratelimit.request_address``).
"""

from girder import auditLogger

from . import ratelimit


def audit(event, **details):
    """Log ``mcp_auth.<event>`` with ``details``, which must be storable in MongoDB."""
    details['clientAddress'] = ratelimit.request_address()
    auditLogger.info(f'mcp_auth.{event}', extra={'details': details})
