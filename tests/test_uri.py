import pytest

from girder_mcp_auth.uri import canonical_origin, canonical_resource, is_secure_or_loopback


@pytest.mark.parametrize(
    ('url', 'expected'),
    [
        ('https://mcp.example.org/mcp', 'https://mcp.example.org/mcp'),
        ('https://mcp.example.org/mcp/', 'https://mcp.example.org/mcp'),
        ('HTTPS://MCP.Example.org/mcp', 'https://mcp.example.org/mcp'),
        ('https://mcp.example.org', 'https://mcp.example.org'),
        ('https://mcp.example.org:8443/', 'https://mcp.example.org:8443'),
        ('https://mcp.example.org:443/mcp', 'https://mcp.example.org/mcp'),
        ('http://[::1]:80/mcp', 'http://[::1]/mcp'),
        ('https://mcp.example.org/Server/MCP', 'https://mcp.example.org/Server/MCP'),
    ],
)
def test_canonical_resource(url, expected):
    assert canonical_resource(url) == expected


@pytest.mark.parametrize(
    'url',
    [
        'mcp.example.org',
        'https://mcp.example.org/mcp#frag',
        'https://mcp.example.org/mcp?x=1',
        'https://user:pw@mcp.example.org/mcp',
        'ftp://mcp.example.org',
    ],
)
def test_canonical_resource_rejects(url):
    with pytest.raises(ValueError):
        canonical_resource(url)


@pytest.mark.parametrize(
    'url',
    [
        'https://Girder.Example.org/api/v1',
        'https://girder.example.org:443',
        'https://user:pw@girder.example.org/',
        'HTTPS://girder.example.org',
    ],
)
def test_canonical_origin(url):
    assert canonical_origin(url) == 'https://girder.example.org'


def test_canonical_origin_keeps_other_ports():
    assert canonical_origin('http://Localhost:8080/x') == 'http://localhost:8080'
    assert canonical_origin('http://[::1]:80/') == 'http://[::1]'


@pytest.mark.parametrize(
    ('url', 'ok'),
    [
        ('https://example.org', True),
        ('http://localhost:8080', True),
        ('http://127.0.0.1', True),
        ('http://[::1]:5000/mcp', True),
        ('http://example.org', False),
    ],
)
def test_is_secure_or_loopback(url, ok):
    assert is_secure_or_loopback(url) is ok


def test_package_root_does_not_import_girder():
    import subprocess
    import sys

    code = (
        'import sys, girder_mcp_auth, girder_mcp_auth.uri; '
        'sys.exit(1 if "girder" in sys.modules else 0)'
    )
    assert subprocess.run([sys.executable, '-c', code], check=False).returncode == 0
