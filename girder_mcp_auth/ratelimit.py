"""Per-client-IP request limits for the unauthenticated endpoints that create state (R6, R7).

The client IP is ``cherrypy.request.remote.ip``, which Girder takes from ``X-Forwarded-For``
(it turns on CherryPy's proxy tool): the proxy in front of Girder must replace that header,
not pass a client's own through. Traefik does so for clients it does not trust.
"""

import datetime
import time

import cherrypy
from pymongo import ReturnDocument

from .models import McpRateCount

WINDOW = 3600


def over_limit(name, limit):
    """Count this request against ``name``; True once this IP made more than ``limit`` this hour.

    A ``limit`` of 0 turns the limit off. Fixed hourly windows: simple, and a burst across a
    window boundary can reach twice the limit, which is fine for what these bound.
    """
    if not limit:
        return False
    window = int(time.time()) // WINDOW
    doc = McpRateCount().collection.find_one_and_update(
        {'_id': f'{name}:{cherrypy.request.remote.ip}:{window}'},
        {
            '$inc': {'count': 1},
            '$setOnInsert': {
                'expires': datetime.datetime.fromtimestamp((window + 1) * WINDOW, datetime.UTC)
            },
        },
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return doc['count'] > limit


def retry_after():
    """Seconds until the current window ends."""
    return WINDOW - int(time.time()) % WINDOW
