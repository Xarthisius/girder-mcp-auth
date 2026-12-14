"""Server-rendered pages of the authorization flow (``templates/``).

Autoescaping is on for every template. No page may be framed, so the consent form cannot be
clickjacked.
"""

import cherrypy
import jinja2
from girder.api.rest import setRawResponse, setResponseHeader

_env = jinja2.Environment(
    loader=jinja2.PackageLoader('girder_mcp_auth', 'templates'),
    autoescape=True,
    undefined=jinja2.StrictUndefined,
)

_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"


class PageError(Exception):
    """Raised inside a flow endpoint to answer with an error page instead of JSON."""

    def __init__(self, title, message, status=400):
        super().__init__(message)
        self.title = title
        self.message = message
        self.status = status


def render(template, title, status=200, **context):
    setRawResponse()
    cherrypy.response.status = status
    setResponseHeader('Content-Type', 'text/html; charset=utf-8')
    setResponseHeader('Content-Security-Policy', _CSP)
    setResponseHeader('X-Frame-Options', 'DENY')
    setResponseHeader('Referrer-Policy', 'no-referrer')
    setResponseHeader('Cache-Control', 'no-store')
    return _env.get_template(template).render(title=title, **context).encode('utf8')


def error_page(error):
    return render('error.html', error.title, error.status, message=error.message)
