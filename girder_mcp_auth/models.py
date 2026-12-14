"""The plugin's collections. P1 declares them and their indexes; P2 adds behaviour.

Secrets (authorization codes, refresh tokens, browser nonces) are stored only as hashes.
Short-lived documents carry an ``expires`` field with a TTL index; Mongo deletes them
lazily (about every 60 s), so code that loads one checks ``expires`` itself.
"""

from girder.constants import SortDir
from girder.models.model_base import Model


class _McpModel(Model):
    def validate(self, doc):
        return doc


class McpClient(_McpModel):
    """Registered clients: DCR, pre-registered, and cached CIMD documents (mcp-auth D13)."""

    def initialize(self):
        self.name = 'mcp_auth_client'
        self.ensureIndex(('clientId', {'unique': True}))
        # DCR garbage collection: clients with no grant, by age.
        self.ensureIndex('created')


class McpAuthRequest(_McpModel):
    """Pending authorizations: request parameters, browser-nonce hash (D14), then ``userId``."""

    def initialize(self):
        self.name = 'mcp_auth_request'
        self.ensureIndex(('expires', {'expireAfterSeconds': 0}))


class McpAuthCode(_McpModel):
    """One-time authorization codes, hashed, valid at most 60 s."""

    def initialize(self):
        self.name = 'mcp_auth_code'
        self.ensureIndex(('codeHash', {'unique': True}))
        self.ensureIndex(('expires', {'expireAfterSeconds': 0}))


class McpGrant(_McpModel):
    """Remembered consent per (user, client, resource) (mcp-auth D7)."""

    def initialize(self):
        self.name = 'mcp_auth_grant'
        self.ensureIndex(
            (
                (
                    ('userId', SortDir.ASCENDING),
                    ('clientId', SortDir.ASCENDING),
                    ('resource', SortDir.ASCENDING),
                ),
                {'unique': True},
            )
        )


class McpRefreshToken(_McpModel):
    """Rotating refresh tokens, hashed, one-time use (mcp-auth D5)."""

    def initialize(self):
        self.name = 'mcp_auth_refresh'
        self.ensureIndex(('tokenHash', {'unique': True}))
        self.ensureIndex('grantId')
        self.ensureIndex('userId')
        self.ensureIndex(('expires', {'expireAfterSeconds': 0}))


ALL_MODELS = (McpClient, McpAuthRequest, McpAuthCode, McpGrant, McpRefreshToken)
