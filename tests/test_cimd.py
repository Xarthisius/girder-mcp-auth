import datetime
import json
import socket
import ssl
import threading
import time

import pytest
import trustme

from girder_mcp_auth import cimd

from .conftest import CIMD_DOCS, CLI_CLIENT

URL = CLI_CLIENT


@pytest.mark.parametrize(
    ('client_id', 'ok'),
    [
        ('https://client.example/meta', True),
        ('https://client.example/', False),
        ('http://client.example/meta', False),
        ('some-dcr-id', False),
    ],
)
def test_is_cimd_client_id(client_id, ok):
    assert cimd.is_cimd_client_id(client_id) is ok


def test_validate_document():
    meta = cimd.validate_document(URL, CIMD_DOCS[URL])
    assert meta['client_name'] == 'Example CLI'
    assert meta['token_endpoint_auth_method'] == 'none'


@pytest.mark.parametrize(
    'change',
    [
        {'client_id': 'https://elsewhere.example/meta'},
        {'redirect_uris': []},
        {'redirect_uris': ['http://example.org/cb']},
        {'token_endpoint_auth_method': 'private_key_jwt'},
    ],
)
def test_validate_document_rejects(change):
    with pytest.raises(cimd.CimdError):
        cimd.validate_document(URL, {**CIMD_DOCS[URL], **change})


@pytest.mark.parametrize('address', ['127.0.0.1', '10.1.2.3', '169.254.169.254', '::1', 'fd00::1'])
def test_non_public_addresses_are_refused(monkeypatch, address):
    monkeypatch.setattr(
        socket, 'getaddrinfo', lambda *a, **k: [(None, None, None, '', (address, 443))]
    )
    with pytest.raises(cimd.CimdError, match='non-public'):
        cimd.fetch_document('https://client.example/meta')


def test_plain_http_is_refused():
    with pytest.raises(cimd.CimdError, match='https'):
        cimd.fetch_document('http://client.example/meta')


@pytest.fixture
def tls_server(monkeypatch):
    """A local https server with a certificate for client.example, reached through the
    vetted-address pin. Yields its URL and a script: ``(bytes, delay)`` pairs it sends once a
    request arrives."""
    ca = trustme.CA()
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ca.issue_cert('client.example').configure_cert(server_ctx)
    client_ctx = ssl.create_default_context()
    ca.configure_trust(client_ctx)
    monkeypatch.setattr(cimd, 'VERIFY', client_ctx)
    monkeypatch.setattr(cimd, '_vetted_address', lambda host, port: '127.0.0.1')

    listener = socket.create_server(('127.0.0.1', 0))
    script = []

    def serve():
        conn, _ = listener.accept()
        try:
            with server_ctx.wrap_socket(conn, server_side=True) as tls:
                request = b''
                while b'\r\n\r\n' not in request:
                    request += tls.recv(4096)
                for data, delay in script:
                    time.sleep(delay)
                    tls.sendall(data)
        except OSError:
            pass  # the client gave up or refused the certificate

    threading.Thread(target=serve, daemon=True).start()
    yield f'https://client.example:{listener.getsockname()[1]}/meta', script
    listener.close()


def response(body, status='200 OK', length=None):
    length = len(body) if length is None else length
    head = f'HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n'
    return head.encode() + body


def test_fetch_over_the_pinned_connection(tls_server):
    url, script = tls_server
    doc = {**CIMD_DOCS[URL], 'client_id': url}
    script.append((response(json.dumps(doc).encode()), 0))
    assert cimd.fetch_document(url) == doc


def test_certificate_is_checked_for_the_urls_host(tls_server):
    url, _ = tls_server
    with pytest.raises(cimd.CimdError, match='failed'):
        cimd.fetch_document(url.replace('client.example', 'other.example'))


@pytest.mark.parametrize(
    ('answer', 'error'),
    [
        (
            b'HTTP/1.1 302 Found\r\nLocation: https://10.0.0.1/\r\nContent-Length: 0\r\n\r\n',
            'HTTP 302',
        ),
        (response(b' ' * (cimd.MAX_BYTES + 1)), 'too large'),
        (response(b'<html>'), 'not JSON'),
    ],
)
def test_bad_answers(tls_server, answer, error):
    url, script = tls_server
    script.append((answer, 0))
    with pytest.raises(cimd.CimdError, match=error):
        cimd.fetch_document(url)


def test_a_trickling_server_hits_the_deadline(tls_server, monkeypatch):
    """R6: every byte arrives well within any per-read timeout, yet the fetch as a whole ends."""
    monkeypatch.setattr(cimd, 'TIMEOUT', 0.5)
    url, script = tls_server
    script.append((response(b'', length=1000), 0))
    script.extend([(b' ', 0.1)] * 100)
    start = time.monotonic()
    with pytest.raises(cimd.CimdError, match='timed out'):
        cimd.fetch_document(url)
    assert time.monotonic() - start < 2


@pytest.mark.plugin('mcp_auth')
def test_cache_and_stale_grace(server, monkeypatch):
    calls = []

    def fetch(url):
        calls.append(url)
        return CIMD_DOCS[url]

    monkeypatch.setattr(cimd, 'fetch_document', fetch)
    first = cimd.load_client(URL)
    cimd.load_client(URL)
    assert len(calls) == 1  # cached

    def failing(url):
        raise cimd.CimdError('down')

    monkeypatch.setattr(cimd, 'fetch_document', failing)
    first['refreshAt'] -= datetime.timedelta(hours=2)
    cimd.McpClient().save(first)
    assert cimd.load_client(URL)['clientId'] == URL  # stale but within grace

    first['refreshAt'] -= datetime.timedelta(days=2)
    cimd.McpClient().save(first)
    with pytest.raises(cimd.CimdError):
        cimd.load_client(URL)
