# The example MCP server as an image. Build from the repository root:
#
#   docker build -f examples/Dockerfile -t xarthisius/girder-mcp-example:dev .
#
# Run with GIRDER_URL (the Girder's public origin, its issuer) and MCP_URL (this server's public
# URL, registered in mcp_auth.resource_servers); in a cluster, also GIRDER_API_URL. It listens on
# port 8000, or MCP_URL's port.
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml PLAN.md ./
COPY girder_mcp_auth ./girder_mcp_auth
RUN pip install --no-cache-dir '.[resource]'
COPY examples/whoami_server.py ./

# Behind a proxy, so not loopback; this also keeps the SDK's localhost-only Host check off.
ENV HOST=0.0.0.0
EXPOSE 8000
USER nobody
CMD ["python", "whoami_server.py"]
