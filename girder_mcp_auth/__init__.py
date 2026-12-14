"""Girder as an OAuth 2.1 authorization server for MCP clients.

Two halves share this package:

- ``girder_mcp_auth.plugin`` — the Girder plugin (needs the ``plugin`` extra);
- ``girder_mcp_auth.resource`` — the resource-server library for MCP servers.

This module must not import Girder: an MCP server imports the resource library without it.
"""
