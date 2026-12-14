import datetime
import socket

import pytest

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
