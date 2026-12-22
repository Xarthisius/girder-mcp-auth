# girder-mcp-auth

Lets MCP clients such as Claude (claude.ai, Claude Code) and the MCP Inspector act for Girder
users, with the access each user approves. Two halves, one package:

- **The `mcp_auth` Girder plugin** makes Girder an OAuth 2.1 authorization server for MCP:
  metadata, sign-in through the user's Girder session or an OAuth provider, a consent page,
  tokens, refresh, revocation, and a **Connected apps** tab where users see and disconnect
  clients.
- **`girder_mcp_auth.resource`** turns an [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk)
  server into a resource server for that Girder: it checks each caller's token and calls Girder as
  that user. It does not need Girder installed.

An MCP access token is a Girder token with narrow scopes (never `core.user_auth`), bound to one MCP
server. Requires Girder 5.0.25 or later.

[`docs/how-it-works.html`](https://github.com/Xarthisius/girder-mcp-auth/blob/main/docs/how-it-works.html) animates the whole flow, from the first tool call
to a disconnect, and ranks the design decisions that carry the security. Open it in a browser.

## Install

Releases are on [PyPI](https://pypi.org/project/girder-mcp-auth/) and
[GitHub](https://github.com/Xarthisius/girder-mcp-auth/releases). Both carry the built web client,
which a git checkout does not have, and without it the plugin does not load.

```bash
# On Girder: the plugin
pip install 'girder-mcp-auth[plugin]'

# In an MCP server: the resource library (no Girder)
pip install 'girder-mcp-auth[resource]'
```

From a checkout, build the web client before installing the plugin:
`(cd girder_mcp_auth/web_client && npm ci && npm run build) && pip install '.[plugin]'`.

## Set up Girder

Enable the `mcp_auth` plugin, restart, and open its admin page. Once **Enabled** is saved (step 5)
it warns about the issuer, the OAuth redirect and the proxy count; nothing checks the other steps.

1. **Issuer.** Girder's public origin as clients see it, such as `https://girder.example.org`.
   Leave it empty to use the origin of `core.server_root`.
2. **MCP servers** (`mcp_auth.resource_servers`). One line each: the server's URL exactly as users
   enter it in their client, then a name shown to users. Tokens are issued only for these. A
   server missing here fails with `invalid_target`, which claude.ai shows only as "couldn't
   finish connecting": the reason is in Girder's access log.
3. **OAuth redirects.** Add `<issuer>/api/v1/mcp_auth/continue/` to the OAuth plugin's allowed
   redirects (`oauth.allowed_redirects`). If that list already has entries, sign-in through
   Globus, ORCID and the like is refused without it; if it is empty, sign-in works, but the OAuth
   plugin then accepts any redirect target, for every login on the site. Users with a Girder web
   session already open sign in with it either way.
4. **Proxies in front of Girder** (`mcp_auth.proxy_count`, default 1). The per-address limits on
   sign-ins and registrations read the client's address from `X-Forwarded-For`, counting this
   many proxies from the right. The admin page warns when the requests it sees disagree.
5. **Enabled.** Tick it and save.

Choices with a default:

| setting | default | |
|---|---|---|
| Allowed clients (`client_hosts`) | empty: any client | Hosts clients may come from: `claude.ai` admits that host only, `*.example.org` its subdomains. A list also turns off dynamic client registration. Removing a host disconnects its clients at once. Use it when you must control where agents come from; an open platform can rely on the consent page. |
| Dynamic client registration | on | Needed by the MCP Inspector; Claude uses its own client ID document instead. Capped and rate limited. |
| Token lifetimes | 1 h access; refresh 30 days, sign in again after 90 | |
| Administrators | refused | Girder's access checks let an admin through every folder, so even a narrow token of theirs reaches everything. While a browser tab is signed in as an admin, sign-in offers **Use another account**. |
| "Share your data" scope (`core.data.own`) | off | Lets clients change who can access a user's data. |

Events (consent, disconnect, refresh-token reuse, registration, rate limits) go to Girder's audit
log; install the `audit_logs` plugin to keep them. The plugin masks codes and tokens in the request
records it writes.

## Write an MCP server

```python
from mcp.server.auth.middleware.auth_context import get_access_token

from girder_mcp_auth.resource import GirderMCPServer

mcp = GirderMCPServer(
    'My Girder tools',
    girder_url='https://girder.example.org',
    resource_url='https://mcp.example.org/mcp',  # as listed in the Girder's MCP servers
    scopes=['core.user_info.read'],               # what every tool needs
)


@mcp.tool()
def whoami() -> str:
    return mcp.girder().get('user/me')['login']


@mcp.tool(scopes=['core.data.read'])  # asked for when a client first calls it
def list_my_folders() -> list[str]:
    userId = get_access_token().subject
    return [f['name'] for f in mcp.girder().listFolder(userId, 'user')]


mcp.run('streamable-http', host='0.0.0.0', port=8000, streamable_http_path='/mcp')
```

- `mcp.girder()` is a [girder_client](https://girder.readthedocs.io/en/latest/python-client.html)
  acting as the current caller, with only their token's scopes.
- Clients ask for `scopes` at sign-in. A tool needing more names them in `scopes=`: a call with a
  token lacking them gets `403 insufficient_scope`, and Claude and the Inspector then ask the user
  for them and retry.
- `api_url='http://girder:8080/api/v1'` reaches Girder somewhere other than `girder_url` (in a
  cluster, say); the issuer is still `girder_url`'s origin.
- [`examples/whoami_server.py`](https://github.com/Xarthisius/girder-mcp-auth/blob/main/examples/whoami_server.py) is a complete server, with a
  [Dockerfile](https://github.com/Xarthisius/girder-mcp-auth/blob/main/examples/Dockerfile).

### Scopes and your Girder endpoints

The core scopes on offer are `core.user_info.read`, `core.data.read`, `core.data.write` (implies
read) and, if enabled, `core.data.own`. A tool can only reach endpoints that accept its token:

- An endpoint that is plain `@access.user` requires a full session (`core.user_auth`) and refuses
  every MCP token. Opt it in with a scope: `@access.user(scope=TokenScope.DATA_READ)`.
- **A public endpoint with no scope (plain `@access.public`) answers an MCP token as an anonymous
  caller**, without an error. A tool that expects the user's view gets the public one. Name a
  scope to fix it: `@access.public(scope=TokenScope.DATA_READ)`.
- A plugin can offer its own scopes. Load `mcp_auth` first, then register them; the consent page
  shows the name and description:

  ```python
  from girder.plugin import getPlugin
  from girder_mcp_auth.scopes import register_mcp_scope

  def load(info):
      getPlugin('mcp_auth').load(info)
      register_mcp_scope(
          'myplugin.jobs.submit', 'Submit jobs', 'Start jobs in your name.',
      )
  ```

## Know before you deploy

- **Tokens work against Girder directly.** A client holding an MCP token can call `/api/v1` with
  it, not only your MCP server: the token's scopes are the limit, and the consent page says what
  they allow.
- **Turning the plugin off revokes nothing.** Live access tokens keep working against `/api/v1`
  until they expire (at most the access-token lifetime). To cut clients off, have users disconnect
  them, or list allowed clients that exclude them.
- **A disconnect takes up to a minute to reach an MCP server.** The resource library reuses each
  token check for 60 s, so for that long a disconnected client's calls still reach Girder with the
  deleted token: endpoints that need a scope refuse it, public ones answer it as anonymous.
- **Serve Girder over https with HSTS**, on a host whose sibling subdomains you trust. Sign-in binds
  to the browser with a cookie; anyone who can set cookies for the host (plain-http injection, a
  compromised subdomain) could defeat that binding.
- **Bind your handles to the user.** If a tool returns an ID that later calls accept (a job, a
  session, an upload), check on each call that it belongs to the token's user.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[test]'
(cd girder_mcp_auth/web_client && npm ci && npm run build)
.venv/bin/pytest          # needs MongoDB on localhost:27017 and Redis
```

[`PLAN.md`](https://github.com/Xarthisius/girder-mcp-auth/blob/main/PLAN.md) holds the design decisions, what was verified with which clients, and the
open risks.
