# girder-mcp-auth — plan

> Make any Girder 5 deployment an **OAuth 2.1 authorization server for MCP clients**, and give each
> project's MCP server a small library that turns it into a correctly-behaving **resource server**
> against that Girder. One implementation, shared by every project built on the Girder + MongoDB +
> Redis core (SIVACOR first); a project adopting it writes only its MCP tools and opts its endpoints
> into scopes. This repo holds two things: the Girder plugin (`girder_mcp_auth`) and the resource-
> server library (`girder_mcp_auth.resource`, importable without Girder). "Done" means a claude.ai
> custom connector, Claude Code and the MCP Inspector can each discover, register, log a user in
> through the deployment's existing OAuth providers, call a scoped tool, refresh, and be revoked —
> on `deploy-dev` of the first adopting project.
>
> **Nothing here is SIVACOR-specific, and nothing must become so.** SIVACOR's adoption is planned
> separately in `sivacor/development_notes/12_mcp_server_plan.md`. If a requirement only makes
> sense for one project, it belongs in that project.
>
> **Reading the timestamps.** Token and grant documents are stored in UTC, as all Girder documents
> are. Consent-page times shown to a user are rendered in the deployment's configured timezone.

## RESUME HERE

- **State right now:** P2 done (2026-12-14): the whole authorization server works in tests —
  CIMD/DCR clients, provider or session login, consent, code + PKCE, refresh rotation with reuse
  detection, revocation, grant management, user-removal cleanup. P3 done (2026-12-14):
  `girder_mcp_auth.resource` and `examples/whoami_server.py` (also an image, `examples/Dockerfile`),
  tested end to end in CI and run through the MCP Inspector on `deploy-dev` — register, sign in,
  consent, token, tool calls. P4 done locally (2026-12-15): Claude Code and the Inspector pass
  discover → revoke, step-up included once the `403` names the scopes; two bugs found and fixed (see
  the [P4 table](#p4--real-client-matrix)). P5 done (2026-12-15): a **Connected apps** tab on the
  account page and the plugin's admin page (`girder_mcp_auth/web_client/`). P6 done (2026-12-15):
  per-IP rate limits on `/register` and `/authorize` keyed on the address the outermost trusted
  proxy saw (`proxy_count`), and R6/R7 closed (PR #7); audit events through Girder's `auditLogger`
  (2026-12-15, `ratelimit.audit`, PR #9); R13, the `__Host-` browser cookie (PR #10); and the
  [threat-model review](#p6--threat-model-review), which closed R11 and R14; its open choices are
  all built (D19 revised, D25, D26 per-tool scopes). A security review of
  P1–P2 (2026-12-14, two rounds) fixed token-lifecycle races, decommissioned resources and scopes, a
  cookie bomb and DCR exhaustion; what it left for later is under [Security
  review](#security-review-2026-12-14).
- **Next action:** **SIVACOR 12-P4** (`sivacor/development_notes/12_mcp_server_plan.md`): its MCP
  server on OAuth, installing `v0.1.0` (README: the plugin from the release wheel, the resource
  library by git URL or wheel). Its exit criterion names `deploy-dev` for claude.ai too, which
  cannot reach it: run claude.ai on a public host, as P4 did.
- **Working on `deploy-dev`:** its `wt_girder` runs this checkout (`/girder-plugins/06-girder-mcp-auth`)
  with hot reload, so a half-applied multi-file edit crashes it, and the restart rebuilds
  `web_client/` as root (then `chown` it back). Keep every intermediate state importable. After
  changing `web_client/`, run `npm run build` in it. After changing `resource.py` or the example,
  rebuild and roll the example server: `docker build -f examples/Dockerfile -t
  xarthisius/girder-mcp-example:dev . && docker service update --force wt_mcp_example`. Claude
  Code has `girder-example` (`https://mcp.local.xarthisius.xyz/mcp`) in this project's local MCP
  config for client checks.
- **Conventions:** `CLAUDE.md` — ease of understanding first, use libraries, less code.
- **Proposed, not scheduled:** [autonomous agents](#autonomous-agents-proposed-p8) (D21–D24,
  P8). P5–P7 do not build any of it; P5 only must not preclude it.
- **Blocked on:** nothing.
- **Minimum Girder version: 5.0.25** — the first release with the OAuth plugin's
  `ALLOWED_REDIRECTS` (D8 depends on it).
- **Do not:**
  - issue a token carrying `core.user_auth` to an MCP client, ever (D3);
  - put any adopting project's scopes or endpoints in this repo;
  - accept `Authorization: Bearer` on Girder's own API as a shortcut — Girder reads tokens only
    from `?token=` / `Girder-Token` / opt-in cookie (`girder/api/rest.py:152-176`), and the resource
    library translates (D9);
  - carry anything in the query string of a URL handed to the OAuth plugin as `redirect` — its
    `_add_qparam_to_url` mangles existing query parameters (see P0.3);
  - mint a Girder session token just to identify the user during login (D8).

## Background: what Girder already provides

The reason the authorization server lives *in* Girder (D1) is that most of what one needs is
already there, in every project on this stack:

| need | Girder already has |
|---|---|
| user identity, login | users + the stock OAuth plugin (ORCID/Globus/Google… per deployment) |
| token storage, expiry, revocation | `Token` model: `createToken(user, days, scope)`; `days` is a float, so sub-day lifetimes work (`girder/models/token.py:26`); TTL index on `expires` |
| scopes | `TokenScope`, extensible by plugins (`describeScope`); endpoints declare a required scope via `@access.*(scope=…)`; a token without `core.user_auth` only authenticates on endpoints that list one of its scopes (`rest.py:204-207`, `:957`) |
| narrow scopes already honoured by core | folder/item list+get `DATA_READ`, create/update `DATA_WRITE`, ACL changes `DATA_OWN`; file upload `DATA_WRITE`, download `DATA_READ`; `GET /user/me` and `GET /user/:id` `USER_INFO_READ` |
| a hook on OAuth login | `oauth.auth_callback.after` fires with `{provider, token, user}` after the provider identifies the user and before any Girder token is minted; `preventDefault()` makes the callback redirect to the flow's `redirect` **without** minting a token (`girder_oauth/rest.py:219-225`) |
| redirect allowlist | `oauth.allowed_redirects` (`ALLOWED_REDIRECTS`), parsed-URL prefix match, checked at both `/oauth/provider` and the callback (`girder_oauth/rest.py:32-90`) |
| user lifecycle | removing a user deletes every `Token` with that `userId` (`models/user.py:241`); `User().verifyLogin(user)` rejects disabled accounts and enforced policies (`models/user.py:439`) |
| host-root routes | `info['serverRoot']` is the CherryPy tree mounted at `/`; a plugin can `tree.mount(…, '/.well-known/…')` (`girder/utility/server.py:83-109`) |

What is missing is only the OAuth 2.1 *protocol* surface: metadata, client registration, the
authorization-code + PKCE grant, refresh, revocation, introspection and a consent page.

### Core behaviours adopters must know

- **A narrow token on an unscoped `@access.public` endpoint is not rejected — it is treated as
  anonymous.** `handleRoute` defaults `requiredScopes` to `USER_AUTH` (`rest.py:957`), so
  `getCurrentUser()` returns `None` and the endpoint serves its public view. Symptom: "no data",
  not 401/403. Adopters must give every endpoint an MCP tool calls an explicit `scope=`.
- **An unscoped `@access.token` endpoint accepts any token but still resolves the user only for
  `USER_AUTH`** — same mechanism, same symptom.
- **Disabled users' tokens keep working.** `getCurrentUser` does not look at `status`; only
  `verifyLogin` does. Access tokens are short (D5), so the plugin must enforce it at refresh (D16).
- **`Token().load()` does not check `expires`**, and the TTL monitor deletes lazily (≈60 s). Any
  plugin code that loads a token by value checks expiry itself.

## Decisions (D numbers)

Never renumber; code comments cite these as `mcp-auth D3` (this repo has no plan number).

| # | decision | why, in one line | date |
|---|---|---|---|
| D1 | **Girder is the authorization server**, as a plugin — not a standalone proxy service. | Identity, login providers, the token store, scopes and revocation already exist in every deployment; a proxy would rebuild them and add a token store per project. | 2026-12-08 |
| D2 | **Access tokens are ordinary Girder `Token` documents**, with an extra `mcp` sub-document: `{clientId, resource, grantId, chainId}`; the plugin adds an index on `mcp.grantId`. `chainId` names the tokens descended from one authorization code (refresh tokens carry it too), so RFC 7009 revocation ends one chain, not the whole grant (P4). | Validation and revocation are Girder's own; deleting the token is revocation; no second token format to secure. The index keeps grant revocation from scanning the token collection. | 2026-12-08, rev. 2026-12-15 |
| D3 | **An MCP token never carries `core.user_auth`.** Scopes come only from a registry: core's narrow ones (`core.data.read`, `core.data.write`, `core.user_info.read`; `core.data.own` only if a deployment enables it) plus whatever an adopting plugin registers. | A leaked MCP token must be able to do only what the user consented to, not everything they can do. The cost lands on adopters: an endpoint that is plain `@access.user` (i.e. `USER_AUTH`) is unreachable until it opts in, and an unscoped public one silently goes anonymous. That cost is the point. | 2026-12-08 |
| D4 | **Scope registry API**: `register_mcp_scope(id, name, description, *, implies=())`, called from an adopting plugin's `load()`. Wraps `TokenScope.describeScope` and adds the consent-page wording. | One call per scope; the consent page lists exactly what was registered. | 2026-12-08 |
| D5 | **Short access tokens (default 1 h), rotating refresh tokens (default 30 d, sliding, absolute cap 90 d).** Refresh tokens live in the plugin's own collection, **stored hashed**, one-time use; reuse of a spent one revokes the whole grant. | OAuth 2.1 requires rotation (or sender-constraining) for public clients; reuse detection is the cheap half of that. | 2026-12-08 |
| D6 | **Public clients only, PKCE S256 mandatory, exact redirect-URI match** — except loopback, where the port is ignored per RFC 8252: `127.0.0.1`, `[::1]` **and `localhost`**. A declared loopback URI with no port (Claude Code's CIMD declares `http://localhost/callback` and `http://127.0.0.1/callback`) matches any port at the same host and path. Metadata advertises `token_endpoint_auth_methods_supported: ["none"]`, `code_challenge_methods_supported: ["S256"]`. | That is the shape every MCP client is; confidential-client machinery would be unused surface. Refusing `localhost` would break the clients we target for RFC purity. Confirmed in P0.1. | 2026-12-08, rev. 2026-12-14 |
| D7 | **Consent is always shown on a new (user, client, resource, scope set)** and remembered as a *grant*; users can list and revoke grants. Revoking a grant deletes its access and refresh tokens. A later request whose scopes the grant already covers skips the page **only when the user signed in at a provider during that request** — not when the browser's Girder session picked the account — and **never with a loopback redirect URI**. | The consent page is the only place a user sees what an agent can do in their name. Any local program can claim a loopback client's CIMD identity, so for those the page is the only check that the user started the flow. A session can be a stale one (D8), and the page is where the user sees whose account it is and can use another; the cost is that web-session users see the page on every reconnect. | 2026-12-08, rev. 2026-12-14 (×2) |
| D8 | **Login never mints a Girder token.** Identity at `/authorize` comes from, in order: (a) an existing Girder web session — the `girderToken` cookie, holding `USER_AUTH`, user passes `verifyLogin`; (b) otherwise an OAuth provider login. For (b) `/authorize` renders a provider chooser (or goes straight to the provider if only one is enabled), building the OAuth `state` itself (`<csrfTokenId>.<redirect>`, the format of `OAuth._createStateToken`) with `redirect` = `/mcp_auth/continue/<requestId>`. The plugin binds `oauth.auth_callback.after`: when the state's redirect is a continue URL, it records `user` on the pending request and `preventDefault()`s, so the callback redirects to `/continue` with no token minted, no cookie overwritten and nothing in the URL. `/continue` also handles `?error=` (disabled / unverified / pending accounts). The consent page (and D20's page) offer **Use another account**: a third decision on the consent form (CSRF-checked) that forgets the identity found and sends the browser to sign in again — needed because a Girder web logout can leave the `girderToken` cookie's token live (seen on deploy-dev, 2026-12-14), so (a) keeps finding the old account. The request remembers the account declined this way, and `/continue` does not take it from the session again: it shows the chooser, naming the account the browser is still signed in as. A provider still signed in as the declined account may hand it back; that login does not count as choosing it, so the consent page shows even with a remembered grant (D7). | No password or provider handling of our own; no token crosses the browser; the user's existing web session is neither replaced nor destroyed. The request ID goes in the path because `_add_qparam_to_url` mangles query strings. The `state` format is undocumented, so a test pins it. | 2026-12-08, rev. 2026-12-14 |
| D9 | **The resource library translates `Authorization: Bearer` → `Girder-Token`** when it calls Girder on the user's behalf, after validating the token via the plugin's introspection endpoint (D15: audience = this resource, scopes, expiry). | Girder does not read `Authorization` headers; patching Girder core to do so is out of scope. | 2026-12-08 |
| D10 | **Token "passthrough" is deliberate and bounded — and audience binding only protects other MCP servers, not Girder.** The MCP spec forbids an MCP server forwarding a client's token to an upstream that was not its audience. Here Girder is both issuer and upstream. An MCP access token *is* a Girder token: the client holding it can call `/api/v1` directly with `Girder-Token`, bypassing the MCP server. Against Girder the only limit is the token's scopes (D3); the audience check (D15) stops replay at a *different* MCP resource server on the same Girder. | Written down because a reviewer reading the spec will flag it — and should find the honest version of the reasoning, not an overclaim. | 2026-12-08 |
| D11 | **MCP servers run as separate services**, not mounted inside Girder's ASGI app. | Long-lived streamed MCP connections would compete with API workers, and a compromised tool server should not share Girder's process. | 2026-12-08 |
| D12 | **authlib (≥ 1.9.11, < 2) for the grant mechanics**, behind a thin adapter to Girder's request/response objects. It supplies the code grant, PKCE, refresh rotation, 7009, 7591, the 8414/9207 metadata models and the `iss` extension; the plugin supplies RFC 8707, CIMD, loopback matching, S256-only and the 7662-shaped self-introspection (P0.5 list). | Hand-rolled OAuth gets PKCE/redirect validation subtly wrong; authlib's server core is framework-agnostic. Confirmed by the P0.5 spike. | 2026-12-08, rev. 2026-12-14 |
| D13 | **Client registration: CIMD first, DCR as a bounded fallback.** Metadata advertises `client_id_metadata_document_supported: true`; an `https` `client_id` with a path is fetched at `/authorize` (JSON, `client_id` equal to the URL, `redirect_uris` required; cached for a fixed hour, with a day of grace if a refetch fails; SSRF-guarded — https only, private/loopback/link-local addresses refused after resolution, a size cap and one deadline for the whole fetch, no redirects, no proxies). DCR (`/register`) stays **on by default** but bounded — a cap on total clients, clients with no grant garbage-collected after 24 h (on each registration), and a per-IP rate limit (P6) — and accepts `application_type: "native"` with loopback redirects. A setting can disable DCR. Only `/authorize` fetches a `client_id` URL not yet cached; cached CIMD documents nobody connected are collected two days past their refresh time (P6). | 2026-07-28 deprecates DCR in favour of CIMD, and claude.ai and Claude Code both use CIMD — claude.ai only when metadata has both the CIMD flag and `"none"` auth method. But the MCP Inspector uses DCR unless the user configures a CIMD URL, so DCR cannot go yet. Fixed-hour caching instead of `Cache-Control`: simpler, and enough. | 2026-12-08, rev. 2026-12-14 (×2), 2026-12-15 |
| D14 | **A pending authorization request is bound to the browser that started it.** `/authorize` sets an HttpOnly, Secure, SameSite=Lax cookie `__Host-mcp_auth_browser` with **path `/`** holding a random browser ID (reused if already set) whose hash is stored on the request. **One cookie per browser, not per request**, so a page that opens `/authorize` repeatedly cannot push the cookie header past a proxy's size limit (a cookie bomb), and several sign-ins in one browser still work. The `__Host-` prefix (R13) means only this host, over https, can set it — not a sibling subdomain, nor an injected plain-http response; browsers refuse it without `Secure`, so an `http` (loopback, development) issuer gets the bare `mcp_auth_browser`. The path matters: the browser then also sends it to the OAuth plugin's callback, where our `auth_callback.after` hook records the user only if the browser ID matches — otherwise it marks the request failed. `/continue` and the consent GET and POST check it again. The consent form also carries a per-request CSRF token. | Without it: attacker starts `/authorize` with their own client, sends the login link to a victim already signed in at the provider (silent login), and POSTs consent themselves — the code goes to the attacker's redirect URI. Lax still lets the cookie ride the provider's top-level redirect back. With the cookie scoped to `/api/v1/mcp_auth` (the first version of this decision) the callback could not see it, and the victim's identity would have been recorded on the attacker's request before any check ran. A per-request cookie (the second version) let any page set dozens. The third version's path `/api/v1` could not take the `__Host-` prefix. | 2026-12-08, rev. 2026-12-14 (×2), 2026-12-15 |
| D15 | **Introspection is self-introspection**: `GET /mcp_auth/introspect`, called by the resource server *with the token being checked* as `Girder-Token`, returns RFC 7662-shaped `{active, scope, client_id, sub, aud, iss, exp, iat, token_type}` for that token only. Anything that is not a live MCP token — none, unknown, expired (checked here, not trusted to the TTL monitor), a web session token, a user no longer `enabled`, or the plugin disabled — is `{"active": false}` with 200. The route is `@access.public`, not `@access.token`: the latter would answer an unknown token with 401 and an expired one with `active: false`, two shapes for one answer. | Only someone already holding the token can ask about it, so it leaks nothing and needs no per-resource-server credential store. The resource server checks `aud` against its own URL. The user-status check costs one indexed read per cache miss (the resource library caches for ≤ 60 s) and closes the window D16 leaves open between refreshes. | 2026-12-08, rev. 2026-12-14 |
| D16 | **User lifecycle is enforced by the plugin.** The refresh grant calls `User().verifyLogin(user)` and refuses (and revokes the grant) for a disabled or removed user. `model.user.remove` deletes the user's grants, refresh tokens and pending requests (core already deletes their `Token`s). | Core does not check `status` on token use, so without this a disabled user's refresh chain runs to the 90-day cap. | 2026-12-08 |
| D17 | **RFC 9207 `iss` in every authorization response** (success and error redirects), with `authorization_response_iss_parameter_supported: true` in metadata. The issuer is the bare origin; metadata is served only at `/.well-known/oauth-authorization-server` (clients try it first for a path-less issuer, and its `issuer` must equal that origin exactly) — no `openid-configuration`. | 2026-07-28 makes `iss` a SHOULD for the AS and a MUST check for clients, and says it will become a MUST; the TS SDK (hence the Inspector) already enforces it. | 2026-12-14 |
| D18 | **RFC 8707 `resource` binds the token.** `/authorize` requires it, compared after canonicalisation (lowercase scheme/host, no trailing slash, no fragment) against the registered resource servers; missing or unknown → `invalid_target`. `/token` checks it when sent. The grant records it; refresh cannot change it. Protected-resource metadata's `resource` is the MCP URL exactly as users enter it, path included. | The spec makes `resource` a client MUST, and the TS SDK sends it on both requests; Anthropic's docs do not mention it; P4 found claude.ai, Claude Code and the Inspector all send it on `/authorize`, so the lenient case (one registered server stood in for a missing `resource`) was removed. | 2026-12-14, rev. 2026-12-15 |
| D19 | **The consent page shows the full redirect URI, and warns, naming its host, when the requested redirect URI is loopback** (the same test that makes D7 always ask). Refresh tokens are issued to any client whose `grant_types` include `refresh_token`; `offline_access` is not listed in `scopes_supported` (which since D27 lists nothing). A spent or unknown refresh token gets `invalid_grant`. | Host display is a spec MUST, and the Security Best Practices ask a consent page for the whole registered URI (P6 review §1) — which includes the host, and for a loopback client the port the code goes to; the loopback warning a SHOULD, because CIMD cannot stop `localhost` impersonation. Judging the requested URI rather than all declared ones is stricter: a client that also declares an https URI is still warned about when it uses its loopback one. Listing `offline_access` makes Claude and the SDK add it (and can force `prompt=consent`); the spec says not to put it in the resource's scopes. Claude treats only `invalid_grant` as "sign in again". | 2026-12-14, rev. 2026-12-14, 2026-12-15 |
| D20 | **Site administrators cannot connect MCP clients unless `mcp_auth.allow_admins` is on (default off).** An admin reaching consent gets a page naming the account, with **Use another account** and **Cancel**; Cancel sends the client `access_denied` ("Administrators cannot connect MCP clients on this site.") without the login, which a client the user never approved must not learn; a refresh for an admin fails and revokes the grant, as for a disabled user (D16); introspection reports an admin's token inactive. Turning the setting off therefore ends existing admin connections within the resource library's cache window. | D3 narrows *what* a token does, not *whose data*: Girder's access checks pass admins through every ACL, so `core.data.read`/`write` from an admin reach every folder on the deployment, and a leaked admin token is far worse than a user's. A deployment that wants admin agents opts in. | 2026-12-14 |
| D25 | **A deployment can admit only clients from the hosts it lists** (`mcp_auth.client_hosts`, empty by default: any client). An entry is a host, matched exactly (`claude.ai` admits `https://claude.ai/…`, not `sub.claude.ai`), or `*.` and a host, its subdomains only (`*.example.org` admits `lab.example.org`, not `example.org`); a client ID naming a port matches no entry (`cimd.client_host`). The check runs in `query_client`, so before any CIMD fetch and on every endpoint. A non-empty list **closes DCR** whatever `dcr_enabled` says — a DCR client's ID has no host — and drops `registration_endpoint` from the metadata. Taking a host off the list **disconnects its clients**: saving the setting deletes their grants, hence every access and refresh token (`plugin.disconnect_unlisted_clients` on `model.setting.save.after`), so they stop at once — against `/api/v1` too, where an access token is an ordinary Girder token — and listing the host again brings nothing back without the user. While a list is set, the admin page shows DCR off and keeps the saved choice. | Two kinds of adopter: an open research platform (SIVACOR) lets any MCP client ask its users, with the consent page as the check (P6 review §10); others need full control of where agents come from. Wildcards only when written, so an entry never admits more than it says. With DCR open the set would not be closed (anyone can register), so the list closes it rather than leaving a second switch to forget; the MCP Inspector then needs a CIMD URL. Removal as a kill switch: refusing at introspection alone would leave the tokens working against Girder for up to the access-token lifetime (D10), and the grants ready to revive. | 2026-12-15 |
| D26 | **A tool can need scopes beyond its server's**: `@server.tool(scopes=[…])` in the resource library. Sign-in asks only for the server's `scopes`; a `tools/call` of such a tool with a token lacking them is answered `403 insufficient_scope` naming the tool's scopes and the token's, so the client re-authorizes for them all (the plugin widens the grant) and retries. `ScopeChallenge` reads the JSON-RPC body of an authenticated `POST` for the tool's name, runs the SDK's own `RequireAuthMiddleware` with the scopes added, and replays the body to the SDK; it sits innermost (`app.user_middleware.append`), after the SDK has checked the token and around the endpoint that answers. The PRM's `scopes_supported` still lists only the server's scopes (the SDK sets it from `required_scopes`). The example server's `list_my_folders` needs `core.data.read` this way. **Claude Code 2.1.311 (deploy-dev, 2026-12-15):** on the `403` it asks the user "needs additional permissions… Re-authenticate now?", re-authorizes for exactly the challenge's scopes, and retries the call; it did not revoke its old tokens this time (they expire). Its *first* sign-in asked for every scope in the AS metadata's `scopes_supported` until D27 removed it; since then it asks for the `401`'s scope alone. **MCP Inspector 2.19.0 (same day, DCR):** sign-in `core.user_info.read`, `whoami` works, `list_my_folders` → `403` → re-authorize for `core.user_info.read core.data.read` → folders listed. | A server with broad tools (writing, sharing) need not ask every user for them at sign-in. The `403` must happen at HTTP: a JSON-RPC error inside a `200` does not make clients step up. Naming the token's scopes too keeps what the client has, since the Inspector asks for exactly the challenge's scopes. Buffering the body costs nothing the SDK does not already do, and only for authenticated callers of a server with such tools. | 2026-12-15 |
| D27 | **The authorization server metadata has no `scopes_supported`.** Clients take the scopes to ask for from the resource: the `401`'s `scope` (`ScopeChallenge`), else its PRM's `scopes_supported`. | Claude Code 2.1.311 asked at first sign-in for every scope the AS listed (`core.data.write` too, for a server needing only `core.user_info.read`), so each consent page offered the site's whole scope registry and per-tool scopes (D26) narrowed nothing. Without the list it asked for the `401`'s `scope` alone, and calling `list_my_folders` then stepped up to `core.user_info.read core.data.read`, nothing more (deploy-dev, 2026-12-15). RFC 8414 only recommends the field, and which scopes an MCP server needs is the server's to say, not the site's. Claude Code also remembers the scopes of its last step-up (`stepUpScope`) and asks for them on later sign-ins; clearing its authentication forgets them. | 2026-12-15 |

## Endpoints the plugin adds

Under Girder's API root unless noted; final paths fixed in P1.

| endpoint | purpose |
|---|---|
| `/.well-known/oauth-authorization-server` (host root) | RFC 8414 metadata, mounted on `info['serverRoot']`. Issuer = the bare origin, so no path-inserted well-known URL is needed; no `openid-configuration` (D17) |
| `POST /mcp_auth/register` | RFC 7591 dynamic client registration (D13); JSON body. `/token` and `/revoke` take `application/x-www-form-urlencoded` |
| `GET /mcp_auth/authorize` | validates the request, sets the D14 cookie, identifies the user per D8, then consent |
| `GET /mcp_auth/continue/:requestId` | return target of the provider login (prefix on `oauth.allowed_redirects`); also receives `?error=` |
| `GET/POST /mcp_auth/consent/:requestId` | server-rendered consent page; POST (browser cookie + CSRF token, D14) issues the code |
| `POST /mcp_auth/token` | `authorization_code` (+PKCE, + `resource` per RFC 8707) and `refresh_token` grants |
| `POST /mcp_auth/revoke` | RFC 7009 |
| `GET /mcp_auth/introspect` | self-introspection (D15) |
| `GET /mcp_auth/grants`, `DELETE /mcp_auth/grants/:id` | the user's connected clients; plain `@access.user` (`USER_AUTH` — the web UI, never an MCP token) |
| `GET /mcp_auth/status` | admin: the issuer in effect, the `/continue` prefix to allow, and the setup problems found (allowlist, `proxy_count` as judged from this very request) — what the admin page shows (P5, P6) |

Collections: `mcp_auth_client`, `mcp_auth_request` (pending authorization, TTL-indexed, minutes;
holds the browser-ID hash and, after login, `userId`), `mcp_auth_code` (TTL-indexed, ≤ 60 s,
one-time), `mcp_auth_grant`, `mcp_auth_refresh` (hashed), `mcp_auth_rate` (rate-limit counts per
client address per hour, TTL-indexed; P6).
Settings (`girder_mcp_auth/settings.py`): `mcp_auth.enabled` (default off), `mcp_auth.issuer`
(bare origin; default the origin of `core.server_root`), `access_token_lifetime` (s, 3600),
`refresh_token_lifetime` / `refresh_token_max_lifetime` (days, 30 / 90), `dcr_enabled` (on),
`dcr_max_clients` (1000), `dcr_rate_limit` and `authorize_rate_limit` (per IP per hour, 20 and
300; 0 turns one off — P6), `proxy_count` (proxies in front of Girder, 1), `allow_data_own` (off),
`allow_admins` (off, D20), `client_hosts` (`[]`: any client; else hosts or `*.` hosts, D25),
and `resource_servers` (`[{url, name}]`, URLs stored canonical — no credential, D15). https only,
except `http` on loopback hosts for local development.

Packaging: one distribution, `girder-mcp-auth`. Base dependencies are `authlib`, `httpx` and `jinja2` —
light, no Girder — because deployments install plugins with a plain `pip install` (an extra
holding them crash-looped `deploy-dev`, 2026-12-14). Girder and `girder-oauth` are the `plugin`
extra. `girder_mcp_auth/__init__.py` imports nothing from Girder (a test enforces it), so an MCP
server can install the resource library alone — with the `resource` extra (`mcp`, `girder-client`,
`cachetools`). Entry point: `girder_mcp_auth.plugin:McpAuthPlugin`.

Web client (P5): `girder_mcp_auth/web_client/`, Backbone + Pug built by Vite into one UMD bundle
that reaches core only through the `girder` global (Girder's `WEB_CLIENT_CONVENTIONS.md`).
`dist/` is not committed: deployments build it as for every plugin (`npm ci && npm run build`,
`deploy-dev`'s `build_plugins.sh`), CI builds it before the tests, and a wheel must be built
after it (`package-data` ships `web_client/dist/*`). Without it the plugin fails to load.

Smaller P2 choices: a missing `scope` is `invalid_scope` (the resource library always sends one);
a client with no `grant_types` may still refresh; CIMD documents are cached for a fixed hour, with
a day of grace if a refetch fails (not per `Cache-Control` — simpler, and enough); RFC 7009
revocation of either token ends its *chain* — the tokens descended from one code, `chainId` on
both kinds (P4: a client that signs in again revokes its old tokens, and the grant, which is the
consent, may hold the new chain too) — and keeps the consent, while refresh
reuse (D5) deletes the grant itself — consent included, so a racing request cannot survive it;
codes and refresh tokens are spent atomically on first presentation (even a failed one), and
`save_token` re-checks the grant after saving, so nothing outlives a revoked grant; every token
issue also re-checks that the grant's resource is still registered and its scopes still offered,
and answers `invalid_grant` if not (clients treat only that as "sign in again"); introspection
reports a token for a no-longer-registered resource as inactive; each `/register` first deletes
DCR clients that got no grant within 24 h (D13), so junk registrations cannot close DCR for good.
P6 added per-IP limits on `/register` and `/authorize` (`ratelimit.py`: a fixed hourly window
counted in `mcp_auth_rate`, our own few lines rather than `limits`, so it uses Girder's database
and its per-test isolation). The client's address is **not** Girder's `remote.ip` — that is the
leftmost `X-Forwarded-For` entry, which a client forges at will — but the one the outermost of
`proxy_count` proxies saw: `proxy_count` entries in from the right of `X-Forwarded-For` + the
socket peer (`ratelimit.client_address`). IPv6 counts per /64. The admin page's status warns
when its own request shows `proxy_count` is wrong: fewer forwarded entries than proxies (the
proxy sets none, so all clients would share one allowance) or entries with `proxy_count` 0.
Checked on `deploy-dev` behind Traefik: a forged leftmost entry counts as the real client.
P6's audit events (`ratelimit.audit`, next to the client address it records) go to Girder's core
`auditLogger` as `mcp_auth.<event>`, which the bundled `audit_logs` plugin stores with time, user
and `remote.ip`; nothing is stored by us, and without that plugin they go nowhere. Events: `consent`
(once the code is issued; `remembered` when a remembered grant skipped the page), `grant_disconnect`
(`userId` is the grant's owner; the record's own user says who did it), `token_revoke` (RFC 7009,
one chain), `refresh_reuse` (D5), `refresh_refused` (disabled, removed or admin, D16/D20, with the
reason), `client_register` (DCR; the name and the number of redirect URIs, not the URIs — the caller
is anonymous), and `rate_limit` (once per client and window; Girder's request log has every refused
request anyway). Each carries `clientAddress`, the rate limits' address, because the record's `ip`
is forgeable. Girder 5.0.27's `audit_logs` stores every request's parameters unredacted, which would
put codes, PKCE verifiers and refresh tokens in the database in clear (Girder's unreleased redaction
masks `refresh_token` and `token`, but not `code` or `code_verifier`), so a filter on `auditLogger`
(`ratelimit.mask_secrets`) masks them in our routes' request records. Not `@disableAuditLog`: that
drops failed attempts too, and misses a request Girder refuses before the handler runs (a repeated
parameter), which it logs in full. `/introspect` is `@disableAuditLog`: resource servers call it on
every cache miss, and its record would say nothing (the token is in a header).
Deliberately no per-IP limit on `/token`: claude.ai refreshes from Anthropic's shared egress, so
one would throttle all its users together; instead `/token` and `/revoke` never fetch a
`client_id` URL not already cached (only `/authorize` does; a cached one still refreshes, so
withdrawn metadata stops working after `STALE_GRACE` everywhere), and garbage collection also
removes cached CIMD documents nobody connected, two days past their refresh time — a day past
the grace, so never one a sign-in may still be using. Girder core refuses any repeated parameter,
query or form (RFC 6749 §3.1); the request adapter relies on that, and a test pins it.
A client's self-chosen name, CIMD or DCR, is kept only if it is a non-blank string of at most
100 characters (`cimd.client_name`; authlib checks nothing about a DCR one); otherwise pages
show the client ID's host or the ID.
Scopes: `core.data.write` implies `core.data.read`, `core.data.own` implies `core.data.write`
(Girder checks scopes literally, so `expand_scopes` writes implied ones onto the token).

Deployment requirements, both shown on the admin page when wrong:
- `oauth.allowed_redirects` must contain `https://<host>/api/v1/mcp_auth/continue`. The plugin
  also checks this at load and logs an error if it is missing (an empty allowlist "works" but
  leaves every other OAuth redirect on the deployment open).
- Each proxy in front of Girder must append to `X-Forwarded-For`, and `mcp_auth.proxy_count` must
  say how many there are (default 1), or the rate limits cannot tell clients apart.

## What the resource library provides

`girder_mcp_auth.resource` (the `resource` extra) — **not** Girder. The `mcp` SDK (2.3) already
does most of a resource server; the module adds what is Girder-specific, about 120 lines:

- `GirderMCPServer(name, *, girder_url, resource_url, scopes, api_url=None)`, an `MCPServer`
  wired to the verifier below. `girder_url` may carry the path Girder is served under: the issuer
  is its canonical origin (`uri.canonical_origin`: lowercase, no credentials, no default port —
  the same function that produces the plugin's issuer, D17), the API defaults to
  `{girder_url}/api/v1`, and `api_url` overrides that (e.g. in-cluster). `AuthSettings(issuer_url=issuer, resource_server_url=resource_url,
  required_scopes=scopes, validate_token_resource=True)`. From that the SDK serves
  `/.well-known/oauth-protected-resource/<mcp path>` (RFC 9728) with exactly one entry in
  `authorization_servers` (claude.ai reads only the first) and `scopes_supported` = `scopes`;
  answers a missing or bad token `401` with `WWW-Authenticate: Bearer resource_metadata=…`, a
  token missing a required scope `403 insufficient_scope`; and refuses tokens that are expired or
  whose `aud` is another server (D10).
- `IntrospectionVerifier`: the SDK's `TokenVerifier`, backed by self-introspection (D15) and
  checking `iss`, with a positive cache (`cachetools.TTLCache`, 60 s, keyed by token hash) so
  every tool call is not a Girder round-trip. A revoked token therefore lives at most that long —
  an explicit, documented trade. A non-ASCII token or a Girder `4xx` is an invalid token (`401`);
  Girder down (`5xx`, no connection, a non-JSON answer) is an error, not "inactive", so clients do
  not discard valid tokens during an outage.
- `GirderMCPServer.girder()`: a `girder_client.GirderClient` acting as the current tool's caller
  (token set as `Girder-Token`, D9). The SDK runs sync tools on a worker thread, so the
  synchronous client is fine there.
- An example server, `examples/whoami_server.py` (`whoami`, `list_my_folders`), nothing
  project-specific.
- `ScopeChallenge`: middleware adding `scope="…"` to the SDK's `401`/`403` Bearer challenges
  (unless one already names them), which the SDK leaves out: the scopes the request needs, then
  the token's others. Added in P4: without it neither the Inspector nor Claude Code steps up —
  they refresh with the scopes they have and give up. It also enforces per-tool scopes (D26).
- HTTP goes through `httpx2`, which `mcp` already depends on, so an MCP server installs no second
  HTTP library. (The plugin's CIMD fetch uses `httpx`.)

Left out of the first plan, on purpose (P4 found the first unneeded: clients read the
path-inserted URL; Claude Code's probe of the root is a harmless 404):
- **Metadata at the host root.** The `401` names the path-inserted URL, which clients read first.
- **Adopter docs** (that an unscoped public endpoint answers a narrow token anonymously): P7's
  README.

## Phases

| # | phase | status | evidence it is done |
|---|---|---|---|
| P0 | **Verify the assumptions** (list below) | **done** 2026-12-14 | each item answered here with source/measurement |
| P1 | Plugin skeleton: collections + indexes, settings, scope registry (D4), metadata endpoint at host root, self-introspection (D15), allowlist check at load | **done** 2026-12-14 | 66 tests, 97% line coverage; metadata passes authlib's RFC 8414 + 9207 validators (`tests/test_metadata.py`), and both it and introspection answer through Girder's real ASGI app (`asgiBoundServer`) |
| P2 | Flows: registration, authorize → login (D8: session cookie, provider chooser, `auth_callback.after` hook) → consent with browser binding (D14), token (code + PKCE, refresh rotation + reuse detection, `verifyLogin` on refresh), revocation, user-removal cleanup (D16); CIMD fetch (D13), `iss` (D17), `resource` binding (D18) | **done** 2026-12-14 (`tests/test_flow.py`, `test_registration.py`, `test_cimd.py`; 119 tests, 94% lines) | pytest-girder tests drive the full flow with a fake OAuth provider, including: the D14 attack fails; no `Token` is minted during login; existing web session survives; `state` format test; disabled user cannot refresh |
| P3 | Resource library + example server | **done** 2026-12-14 | `tests/test_resource.py` (real Girder + real MCP server, incl. a token from the full flow calling a tool); the web MCP Inspector against `deploy-dev` (example image behind Traefik, Girder at `girder.local.xarthisius.xyz`): DCR, provider sign-in as a non-admin, consent, token, `whoami` and `list_my_folders` work |
| P4 | Real-client matrix on a `deploy-dev` (claude.ai needs a publicly reachable one, see P0.1): claude.ai custom connector, Claude Code, MCP Inspector (+ any other client a project names) | **done** 2026-12-15: Claude Code, Inspector on `deploy-dev`; claude.ai on a public host | a table here: client × {discover, register, login, call, refresh, step-up, revoke}, plus: does each send `resource` (D18), and claude.ai's CIMD `client_id` |
| P5 | Grants UI (Girder web-client plugin page, following the "`girder` global, no runtime import of `@girder/core`" rule) + admin settings page | **done** 2026-12-15 | a Playwright run against a local Girder (scratch database): the account page's **Connected apps** tab lists a CIMD client "from" its domain and a DCR one as "unverified", Disconnect removes it; the admin page shows the allowlist problem, refuses a server with no name, saves canonical URLs and lifetimes past the old maximum; no page errors. On `deploy-dev` the tab lists the user's real clients. Disconnect is `DELETE /mcp_auth/grants/:id`, whose next-call 401 P4 verified |
| P6 | Hardening: rate limits, DCR caps + GC and CIMD SSRF guard (D13), audit log of grant/revoke/refresh-reuse events, threat-model review against the MCP spec's security-best-practices page | **done** 2026-12-15: rate limits and R6/R7 (PR #7, `tests/test_limits.py`), audit log (PR #9, `tests/test_audit.py`), R13 (PR #10), threat-model review; DCR caps + GC and the CIMD SSRF guard were done in P2 and the security review | [P6 — threat-model review](#p6--threat-model-review) |
| P7 | Release: versioned package, adopter guide (README), first adopter (SIVACOR) on `deploy-dev` | in progress: README (PR #18); **v0.1.0 released** 2026-12-15 on GitHub (no PyPI for now): a `v*` tag on main runs the tests, which build the wheel and sdist (built web client included), and `release.yaml` attaches them to a release; both README install commands checked from a clean environment. Left: SIVACOR 12-P4 | SIVACOR's 12-P4 passes |
| P8 | *Proposed:* [autonomous agents](#autonomous-agents-proposed-p8) — agent accounts, approval, client credentials, scope caps, tool allowlists, kill switch | not scheduled; P8.0 first | an agent with no browser calls a tool as itself; disabling it ends its access within the configured window |

### P4 — real-client matrix

Against `deploy-dev` (Girder at `girder.local.xarthisius.xyz`, the example server at
`mcp.local.xarthisius.xyz/mcp`), signing in with Globus as a non-admin; read from Girder's and the
example server's logs.

| | Claude Code 2.1.311 (2026-12-15) | MCP Inspector (P3) | claude.ai (2026-12-15, public host) |
|---|---|---|---|
| discover | ✅ 401 → path-inserted PRM → AS metadata | ✅ | ✅ 401 → path-inserted PRM → AS metadata (fetched by claude.ai's backend, `python-httpx`) |
| register | ✅ CIMD, `https://claude.ai/oauth/claude-code-client-metadata`; no DCR | ✅ DCR | ✅ CIMD, `https://claude.ai/oauth/mcp-oauth-client-metadata` ("use Claude's own client"); no DCR |
| redirect URI | `http://localhost:<random>/callback`, matched portless (D6) | `http://127.0.0.1:6274/oauth/callback` | `https://claude.ai/api/mcp/auth_callback` |
| `resource` (D18) | ✅ sent on `/authorize`, verbatim from PRM | ✅ | ✅ sent on `/authorize`; with the server missing from `resource_servers`, `invalid_target` showed only as "couldn't finish connecting" — claude.ai drops `error_description` |
| login | ✅ session account (an admin) refused (D20) → Use another account → Globus → consent | ✅ | ✅ session account (an admin) refused (D20) → Use another account → Globus → consent; asked only for the `401`'s `core.user_info.read` (D27) |
| call | ✅ `whoami`, `list_my_folders` | ✅ | ✅ `whoami`, `list_my_folders` |
| refresh | ✅ access token expired in Mongo: 401 → `/token` → retry, no browser; old refresh token spent | ✅ (its P3 token aged out): 401 → `/token` → retry | ✅ proactive: `POST /token` → 200 with no `401` or `/authorize` before it (Girder refetched its client ID document, the hour's cache gone), then calls work |
| step-up | ✅ once the `403` names the scopes: re-authorizes for all of them, then revokes its old tokens | ✅ once the `403` names the scopes: re-authorizes, consent, retry | ✅ `403` → re-authorizes for exactly the challenge's scopes, consent, retry; old tokens not revoked; a later fresh connection asks only for the `401`'s scopes again |
| revoke | ✅ grant deleted: next call 401, refresh `invalid_grant`, Claude Code asks to sign in again | not tried (same server path) | ✅ grant deleted: within the 60 s cache a call reached Girder anonymously (`user/me` → `null`, D15); then introspection inactive → 401 → refresh `invalid_grant` |

Found and fixed (2026-12-15):
- Back to the consent page after **Use another account** was a 400 dead end ("Sign-in did not
  complete"); it now sends the browser to sign in again
  (`test_back_to_consent_after_another_account_signs_in_again`).
- **Step-up never happened**: on `403 insufficient_scope` both clients refreshed with the scopes
  they had, retried and gave up. The Inspector (2.13.0, read in its source) takes the scopes to
  ask for only from the challenge's `scope`, which the SDK does not send. `ScopeChallenge` adds it.
- **Revoking old tokens killed new ones.** After re-authorizing, Claude Code revokes its old
  access and refresh tokens; revocation ended every token of the grant, and the new sign-in had
  widened that same grant, so its fresh token died too (the tool then saw Girder answer `user/me`
  anonymously within the 60 s cache, D15). Revocation now ends only the token's chain
  (`test_revoking_old_tokens_spares_a_new_sign_in`).

Not seen: refresh reuse by a benign double refresh (R11), and any need for CORS (R14) — both
clients call `/token` outside a browser. Seen, harmless: after a new token Claude Code probes
`/.well-known/oauth-protected-resource` at Girder's root (404). D18's lenient case stays until
claude.ai is checked.

### P6 — threat-model review

Against the MCP spec's [Security Best Practices](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices)
(2026-07-28), section by section, 2026-12-15. Several sections are written for a *proxy* MCP
server in front of a third-party authorization server; here Girder is the authorization server
and its OAuth providers are the third party, so the analogue is checked. No code change came out
of it; the open choices are at the end.

| § | attack | here |
|---|---|---|
| 1 | **Confused deputy** — a consent cookie at the third party lets an attacker's (DCR) client get a code without the user's consent | Consent is per (user, client, resource), stored server-side as a grant (D7), never a cookie; a new client always gets the page. A remembered grant skips it only after a fresh provider sign-in and never for loopback, and the code still goes only to that client's registered redirect URIs. Consent page MUSTs: client name, never alone (R4); scopes; the full redirect URI (D19; open choice 1, done); CSRF token plus browser binding (D14); `frame-ancestors 'none'` and `X-Frame-Options: DENY` (`pages.py`). Cookie MUSTs: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax` (R13), a random ID whose hash is stored server-side. Its rule "bind the cookie to the `client_id`" is for consent cookies; ours holds no consent; it ties each pending request to the browser that started it. Redirect URIs: exact match except a loopback port (RFC 8252, D6); DCR clients cannot change theirs (no update endpoint). `state`: the provider round trip uses the OAuth plugin's CSRF token — random, server-side, single-use (deleted on validation), 15 min (R6). The rule to set the `state` cookie only *after* consent assumes consent comes before the provider redirect; here sign-in comes first (the page must say whose account it is, D8), and the browser binding is what stops login CSRF (D14). |
| 2 | **Token passthrough** — accepting tokens issued for someone else, or forwarding them downstream | The resource library accepts only tokens whose `aud` is its own URL, from its issuer, live per introspection (D15, `IntrospectionVerifier`). It forwards the token to Girder, which issued it: deliberate and bounded (D10) — against Girder the scopes are the limit (D3). The spec's accountability point stands as written in D10: Girder's logs cannot tell a call through the MCP server from the client calling `/api/v1` directly with the same token. |
| 3 | **SSRF** — mostly client-side URL fetching | The one URL an outsider makes us fetch is a CIMD `client_id`: https only, every resolved address must be globally routable (`is_global`), the connection pinned to the vetted address, no redirects, no proxies (`trust_env=False`), 64 KiB, one 5 s deadline (D13, R6); only `/authorize` fetches an uncached one, and it is rate-limited. The resource library fetches only its configured Girder. |
| 4 | **State handle hijacking** | Nothing in this repo mints handles; every MCP request is verified (the SDK, D15). Adopters' tools that mint them must bind them to the token's user: P7's README. |
| 5 | **Local MCP server compromise** | Not applicable: MCP servers here are remote HTTP services (D11). |
| 6 | **Authorization URL validation** (client-side) | Not applicable to us; every URL our metadata publishes is https on the issuer (D17). |
| 7 | **stdio in proxy setups** | Not applicable. |
| 8 | **Mix-up** | `iss` on every authorization response, success and error (D17); the Inspector checks it. |
| 9 | **Localhost redirect impersonation** | The consent page shows the redirect host and warns on loopback, and a loopback request always gets the page, remembered grant or not (D7, D19). |
| 10 | **CIMD trust policies** | An open server: any https `client_id` with a path; the publishing domain is shown next to the client's name (R4). A deployment can list the hosts clients may come from instead (D25, built after this review). |
| 11 | **Scope minimization** | Scopes are narrow, with no wildcard and never `core.user_auth` (D3). But a server requires all of its scopes up front, and `ScopeChallenge` names all of them in every challenge (open item 2) — what the page lists as common mistakes, harmless while a server's list is short and narrow. Consent that widens a grant is audited (`consent`). |

Closed with it: **R11** (no benign double refresh seen in P4; reuse detection stays as D5) and
**R14** (no CORS needed: Claude Code and the Inspector call `/token` outside a browser, and
claude.ai, per its docs, from Anthropic's servers (P0.1) — to confirm with the claude.ai column).

Open choices, none blocking P7 (all done 2026-12-15):
1. ~~Show the full redirect URI on the consent page, not only its host~~ — done: D19 revised.
2. ~~Per-tool scopes in the resource library~~ — built: D26.
3. ~~A setting restricting CIMD clients to allowlisted domains~~ — built: D25.

### P0 — what must be verified before building

1. **Spec revision and client behaviour — answered (2026-12-14).** Target: MCP revision
   **2026-07-28**; no newer revision found (a `draft` tree exists, not diffed). Its authorization
   text confirms the old working assumptions — RFC 9728 metadata (MUST), RFC 8707 `resource` on
   authorize *and* token requests (client MUST), RFC 8414 or OIDC discovery (AS MUST provide one),
   S256 PKCE with `code_challenge_methods_supported` present or the client refuses, step-up via
   `403 insufficient_scope` (SHOULD), refresh rotation for public clients (MUST) — and adds:
   DCR **deprecated** in favour of CIMD (D13); RFC 9207 `iss` (D17); DCR clients send
   `application_type`; client credentials are bound to the AS issuer; consent must show the
   redirect host (D19). Discovery order for a path-less issuer: `oauth-authorization-server`, then
   `openid-configuration`; PRM: `WWW-Authenticate` `resource_metadata`, else path-inserted, then
   root.

   | | claude.ai / Desktop connector | Claude Code | MCP Inspector (TS SDK 2.5) |
   |---|---|---|---|
   | registration | CIMD if metadata has `client_id_metadata_document_supported` **and** `"none"` auth; else DCR; or a user-entered client ID | CIMD (`https://claude.ai/oauth/claude-code-client-metadata`); DCR; or `--client-id` | DCR, unless the user configures a CIMD URL |
   | CIMD `client_id` | Anthropic-hosted, URL **not published** — record it in P4 | above | user-supplied |
   | redirect URI | exactly `https://claude.ai/api/mcp/auth_callback` | `http://localhost:<random>/callback` (CIMD declares portless `localhost` and `127.0.0.1`); `--callback-port` fixes it; v2.1.229 briefly sent `127.0.0.1` | web `http://localhost:6274/oauth/callback`; CLI `http://127.0.0.1:6276/oauth/callback` or ephemeral; `application_type: native` |
   | `resource` (8707) | not documented — **check in P4** | sent on authorize (P4) | sent, verbatim from PRM, on authorize and token |
   | scopes | `WWW-Authenticate` `scope`, else PRM `scopes_supported`; adds `offline_access` if AS lists it | same; `oauth.scopes` overrides | same; adds `offline_access` if AS lists it |
   | refresh | on 401 and up to 5 min before expiry; `invalid_grant` = sign in again | on 401, then retries once | yes |
   | step-up | not documented — **check in P4** | re-authorizes with the `403`'s `scope`; without it, refreshes and gives up (P4) | yes: union of scopes, re-authorize, 1 retry |
   | `iss` (9207) | not documented | not documented | enforced |
   | other | only the first `authorization_servers` entry; a 401 is needed to start sign-in; endpoints time out at 10 s (refresh 30 s); calls from Anthropic's egress range, **public HTTPS on 443 only** | `-p` / Agent SDK cannot run the flow; a configured `Authorization` header disables OAuth | — |

   Consequence for P4: the claude.ai column can only be tested on a deployment reachable from the
   public internet on port 443 (and with Anthropic's egress range allowed through any WAF in
   front of Girder). The local `deploy-dev` domain (`*.local.xarthisius.xyz`) resolves to
   `127.0.0.1` and is not reachable from outside, so it covers Claude Code and the Inspector
   only; claude.ai needs a public host or a tunnel.
2. **Root-path routing — answered.** When Girder owns the host root (no `GIRDER_URL_ROOT` prefix),
   the plugin mounts `/.well-known/…` on `info['serverRoot']` itself (`server.py:83-109`). A
   deployment that puts Girder under a prefix needs a proxy rule; the README gives a Traefik
   example. No ASGI changes.
3. **OAuth plugin redirect handling — answered.** `ALLOWED_REDIRECTS` is in stock Girder since
   5.0.25 (commit `9c64073ce`), so every adopter has it; there is no fork dependency.
   `_add_qparam_to_url` does **not** behave on a URL with a query string: `parse_qs` +
   `urlencode` without `doseq=True` turns `?request=abc` into `?request=%5B%27abc%27%5D` (measured
   2026-12-08). Hence the request ID in the path (D8). Worth a one-line upstream fix, but the
   plan does not depend on it. `GET /oauth/provider` returns JSON, not a redirect — hence the
   plugin's own provider chooser (D8).
4. **Scopes on endpoints adopters will need — answered for core and jobs.** Folder/item/file and
   `/user/me` are narrow-scoped (table above). `girder_jobs`: `GET /job`, `GET /job/:id` and the
   `typeandstatus` routes accept `REST_LIST_JOB_TOKEN_SCOPE`; `PUT /job/:id/cancel` and
   `DELETE /job/:id` are plain `@access.user` (`USER_AUTH` only). An adopter that wants cancel as
   a tool needs it scoped upstream or wrapped by its own endpoint.
5. **authlib coverage — answered (2026-12-14).** authlib 1.9.11 (latest; BSD-3). The spike
   `spikes/p0_5_authlib.py` wires its `AuthorizationServer` to in-memory stand-ins for the plugin's
   collections and passes 22/22 checks: a CIMD client with `localhost`/`127.0.0.1` on any port,
   refused foreign redirect and foreign loopback path, S256-only PKCE (missing and `plain`
   refused), `iss` on success and error redirects, `resource` stored on the code and checked again
   at `/token`, `invalid_target`, single-use codes, `no-store` token responses, refresh rotation
   with reuse revoking the whole grant, 7009 revocation by a public client, 7591 registration of
   an Inspector-shaped native client, and the single-resource default (D18).

   | RFC / feature | authlib | the plugin writes |
   |---|---|---|
   | 6749 code grant, 7636 PKCE | yes | `CodeChallenge` subclass for S256 only: stock accepts `plain`, defaults a missing method to `plain`, and lets a request **with no `code_challenge` through `/authorize`** (it fails only at `/token`) |
   | refresh rotation (OAuth 2.1) | `INCLUDE_NEW_REFRESH_TOKEN = True` + `revoke_old_credential` | hashing, reuse → revoke grant (D5), `verifyLogin` (D16), in `authenticate_refresh_token` |
   | 7009 revocation | `RevocationEndpoint` | `CLIENT_AUTH_METHODS = ["none"]` (default is `client_secret_basic`) |
   | 7591 DCR | `ClientRegistrationEndpoint` | override `generate_client_secret` → `None` (stock always issues a secret); rate limit and caps (D13) |
   | 8414 metadata | validation model only | the document and the `/.well-known` route; the CIMD key is not in authlib's registry but passes validation |
   | 9207 `iss` | `IssuerParameter` extension + metadata model | a response object with a settable `.location`; and adding `iss` itself to errors raised **before** consent (`get_consent_grant` raises, outside the hooked path) |
   | 8707 `resource` | **none** | a check in `validate_authorization_request` / `validate_token_request`, an `InvalidTargetError` class, and passing `redirect_uri`+`state` to it — an error raised in our own validation code is otherwise a 400 page, not a redirect |
   | CIMD | **none** | fetch in `query_client` (also called at `/token` and `/revoke`, so cache it; since P6 those never fetch an uncached one) |
   | loopback redirect match | via `ClientMixin.check_redirect_uri` | the RFC 8252 matcher (D6) |
   | 7662 introspection | `IntrospectionEndpoint`, but it requires client authentication | not used: D15 is our own self-introspection endpoint (`@access.public`) |

   **Girder adapter.** Like authlib's Flask one: an `OAuth2Request` subclass whose `args` are the
   query string, `form` is `cherrypy.request.body.params`, and `payload` merges them (the
   constructor leaves `payload` as `None`); `handle_response` returns a small object that the
   endpoint turns into `cherrypy.response.status`/headers + JSON body, or `HTTPRedirect`. Girder's
   `endpoint` wrapper keeps a status set by the handler and re-raises `HTTPRedirect`
   (`girder/api/rest.py:641-700`); CherryPy parses form bodies on POST; the ASGI bridge is a plain
   WSGI pass-through (`girder/asgi.py`), so nothing about it reaches authlib. Not exercised in a
   running Girder — P1's first test does that. Use the 1.8+ call shape
   (`get_consent_grant` on GET, `create_authorization_response(..., grant=)` on the consent POST);
   the older one warns and will be removed.
6. **Introspection vs `GET /token/current` — answered.** Introspection is needed for the audience
   (`mcp.resource`); self-introspection (D15) gives it without a credential store.

## Autonomous agents (proposed, P8)

Raised 2026-12-15. Everything so far assumes a person at a browser consenting for a client
(Claude Code, claude.ai). A second kind of caller is coming: **an autonomous agent with no
browser**, e.g. in the Programmable Cloud Lab project, where an agent might one day drive a
physical lab whose data Girder governs. That integration is uncertain (more likely not than
yes), so this is planned far enough not to be ruled out, and not built until a project needs
it. P5 must not preclude it: its admin and user pages should have room for an "Agents" list.

**Requirements** (from the user, 2026-12-15): each agent has a human owner, an affiliation and
a purpose; an administrator vets it before it works — site admins first, later a delegated group
(say, lab managers); it may be limited to a list of tools; it runs in a Kubernetes cluster we
control, separate from both the lab and the data system; it acts **either as itself or on
behalf of its owner**, depending on the scenario; and the interactive flow (P1–P4) stays.

**Proposed decisions** (move to the D table when accepted):

| # | proposal | why |
|---|---|---|
| D21 | **An agent is a principal of its own: a Girder account of kind *agent*,** linked to its owner's account, with affiliation and purpose; it cannot log in (no password, no provider). It starts `pending`; an approver enables it. Approvers are site admins, behind one check (`can_approve_agents(user)`) so that a setting naming a Girder group (`mcp_auth.agent_approvers_group`) can extend it later. An agent's data access is Girder's own ACLs: folders are shared with the agent account, not inherited from the owner. | Uses what Girder has — accounts, ACLs, `pending`/`enabled`/`disabled`, `verifyLogin` — so access, approval and disablement need no new model. Requests are logged as the agent, never as its owner. |
| D22 | **Two ways to get a token.** *As itself:* the client-credentials grant, the agent authenticating with `private_key_jwt` (RFC 7523): the plugin stores its public key, there is no shared secret; access tokens of minutes, no refresh token. *On behalf of its owner:* the owner approves once in a browser — the device authorization grant (RFC 8628) suits a headless agent — and the agent, a registered confidential client, then refreshes within D5's caps; tokens act as the owner and record the agent (`mcp.agentId`) for audit. Both: never `core.user_auth` (D3), scopes within the agent's cap (D23). An exception to D6 (public clients only), for registered agents alone. | Client credentials is the standard grant for a caller with no user; a key pair keeps nothing secret on the server. Acting for the owner without a browser is what the device grant is for. Later, the cluster's own service-account tokens (projected, signed by its OIDC issuer) could replace the stored key via the JWT-bearer grant — no key to rotate. |
| D23 | **Each agent has a scope cap and an optional tool allowlist**, set by its approver. Consent and tokens never exceed the cap. Introspection (D15) returns the allowlist; the resource library hides other tools from `tools/list` and refuses calls to them. | Scopes bound what an agent does with *data*, enforced by Girder. A tool allowlist is a real boundary only for what the MCP server alone can do (driving an instrument): anything that is also a Girder endpoint the token can reach directly (D10), so there the scope is the limit. |
| D24 | **A kill switch measured in seconds, and an audit trail.** Disabling an agent (or its owner) makes introspection report its tokens inactive (D15, D16) — so for agents the access-token lifetime and the resource library's cache are settings a deployment can shorten. Agent registration, approval, disablement and every token issue are audited (P6's log). | For a lab, "stops within an hour" is not a kill switch. Authorization is not physical safety either: interlocks, limits on instrument operations and human sign-off for dangerous steps belong in the lab's own control layer and MCP server, never here. |

**P8.0 — verify before building** (as P0 did):
1. MCP's current position on client credentials (an authorization extension) and on the device
   grant; what the SDKs support.
2. authlib: client-credentials grant, `private_key_jwt` client authentication (RFC 7523), the
   device authorization grant (RFC 8628), the JWT-bearer grant — what is there, what the plugin
   writes.
3. Girder: an account that can never log in (no password; is an email required, and must it be
   real?); keeping agents out of user listings and search; what core does with `pending`.
4. Kubernetes: projected service-account tokens from a cluster separate from Girder's — can the
   plugin verify them against that cluster's OIDC issuer?

## Open items

1. ~~**Multiple MCP resource servers on one Girder.**~~ Decided in P2: supported (audience per
   token, D10/D15); the consent page and the grant listing both name the resource server.
2. **Step-up / scope expansion.** A client asking later for a scope it was not granted gets a new
   consent screen. The TS SDK (Inspector) does this; Anthropic documents nothing for claude.ai or
   Claude Code. **P4: Claude Code and the Inspector both do, but only when the `403` names the
   scopes** (`ScopeChallenge`). A tool can need scopes beyond the server's (D26), asked for when
   it is first called; a server that adds a scope later gets a new consent screen, not an error.
3. **Password-only accounts — decided in P2.** The chooser page says to sign in to the site in
   another tab and links to `/continue/<requestId>`, which picks up that web session. No password
   form of our own.
4. **`state` format coupling.** D8 builds and parses the OAuth plugin's private
   `<csrfTokenId>.<redirect>` format. Pinned by a test; an upstream public helper
   (`createOAuthState(redirect)`) would remove the coupling.

## Security review (2026-12-14)

A review of P1–P2 found three token-lifecycle flaws, fixed the same day with regression tests in
`tests/test_flow.py`: a code or refresh token that outlived its grant started a chain the user
could not see or revoke; two racing refreshes could both succeed, forking the chain past reuse
detection (D5); a failed PKCE exchange did not spend the code.

A second round fixed, with tests in `tests/test_flow.py` and `test_registration.py`: removing a
resource server did not stop its grants refreshing (S1); a withdrawn scope made refresh answer a
Girder 400 instead of `invalid_grant` (S2); one cookie per request allowed a cookie bomb (S4, D14
revised); 1000 anonymous registrations closed DCR permanently (S5); two first consents racing hit
the unique index (now one upsert); `/token`, `/revoke`, `/register` and introspection did not
require an issuer. Not issues: repeated parameters (S3) — Girder core refuses them on every
endpoint; a repeated `state` at the OAuth callback fails in the OAuth plugin's own
`_validateCsrfToken` before our hook runs (upstream, harmless).

A third round, on plan/code drift: R5 fixed (the `Secure` flag now follows the issuer's scheme;
test), R8 fixed (D19 revised to the code; unused `Client` properties deleted), D13 and
`CLAUDE.md`'s packaging rule brought in line with what is built, open item 1 closed. R12
decided: admins are refused by default (D20; test).

A fourth round fixed two "before P4" items. R4: pages never show a client's self-chosen name
alone — a CIMD client's name comes with the domain that publishes its metadata, a DCR client's
with an "unverified" tag (`templates/client.html`; tests). R6, first half: the CIMD fetch moved to
`httpx` under one `asyncio.wait_for` deadline (connect to last byte), with `trust_env=False` so no
proxy can bypass the address pin; tests in `tests/test_cimd.py` run real TLS fetches against a
local `trustme` server, including a trickling one. Negative caching of failed fetches was dropped:
an attacker varies the URL, so it bounds nothing; the deadline bounds each fetch and only rate
limits (P6) bound their number.

Left for later:

| # | item | fix | when |
|---|---|---|---|
| R6 | Unauthenticated work with only a per-request bound: a URL `client_id` on `/authorize`, `/token` or `/revoke` triggers a CIMD fetch (now ≤ 5 s each, but unlimited in number); every successfully fetched URL leaves a permanent `McpClient`; every `/authorize` leaves a request and a 6 h Girder `Token`; the DNS lookup before the fetch is bounded only by the resolver's own timeouts. | Caps/GC on the CIMD cache and per-IP limits; consider fetching at `/token` and `/revoke` only for clients already cached (every real client passed `/authorize` first). | **done** (P6): `/authorize` limited per IP; only it fetches an uncached `client_id`; unused CIMD documents collected; the OAuth CSRF token lives 15 min, not 6 h. The DNS lookup stays bounded only by the resolver: moving it under the fetch deadline would leave `asyncio.run` waiting on the resolver thread anyway. |
| R7 | `mcp_auth.dcr_rate_limit` can be set but is not enforced, so an admin may believe they are protected (the P5 admin page leaves it out for that reason). Garbage collection now keeps the cap from closing DCR for good, but a burst still closes it for up to 24 h. Per-IP needs the client IP: behind a proxy `remote.ip` is the proxy's, so the limit depends on trusting `X-Forwarded-For`. | Enforce it in P6 (with a trusted-proxy setting), or drop the setting until then. | **done** (P6): enforced, keyed on the address the outermost trusted proxy saw (`mcp_auth.proxy_count`), with misconfiguration shown on the admin page. |
| R9 | Disabling the plugin revokes nothing: live MCP tokens keep working against `/api/v1` directly (D10) until they expire (≤ access-token lifetime). | Say so in the adopter/admin docs. | P7 |
| R13 | D14 falls to cookie tossing: anyone who can set a cookie for this host (a compromised sibling subdomain, or plain-http injection without HSTS) can plant a browser ID they also hold. The `__Host-` prefix would stop it but requires `Path=/` and `Secure`. | Consider `__Host-` with `Path=/` on https deployments; recommend HSTS in the README. | **done** (P6): `__Host-mcp_auth_browser`, `Path=/`, on https issuers (D14; `tests/test_flow.py`). HSTS goes in P7's README. |
| R14 | `/token`, `/revoke` and `/register` send no CORS headers of their own (only the metadata document does). **Not needed by the web MCP Inspector** (P3 run, 2026-12-14): Girder's log shows its `/register` and `/token` calls coming from its Node backend (`undici`), only `/authorize` and consent from the browser. A client that calls them from page JavaScript would need them; Girder's own `core.cors.allow_origin` is the wrong fix (it sends `Access-Control-Allow-Credentials: true` for the whole API). | If a P4 client needs it: `Access-Control-Allow-Origin: *` without credentials on those three endpoints and an `OPTIONS` override on `McpAuth`. | **closed** (P6 review): not needed — Claude Code and the Inspector call them outside a browser, claude.ai, per its docs, from Anthropic's servers (P0.1; confirm with P4's claude.ai column). Reopen if a browser-based client appears. |
| R11 | Refresh reuse now also catches a benign double refresh by a buggy client, which then must re-consent. Inherent to D5. | Watch for it in P4; no change planned. | **closed** (P6 review): not seen in P4; D5 stays as is. |
| R15 | An error in an anonymous `/authorize` (bad scope, resource, response type) redirected to the client's registered `redirect_uri` at once, so with DCR anyone could bounce a victim off Girder to a URI of their choice (RFC 9700 §4.11.2). | Use authlib 1.10's deferral: `/authorize` stores the request and shows the sign-in page; the consent page validates it again with the user and redirects the error then. | **done** 2026-12-22 (`tests/test_flow.py::test_errors_wait_for_sign_in`, `test_errors_redirect_to_the_client_after_sign_in`) |

## What shipped

Nothing released. Built so far:

- P1 — `plugin.py` (load: oauth dependency, models, `mcp.grantId` sparse index on `token`, core
  scopes, REST, host-root mount, allowlist check, event bindings), `settings.py`, `scopes.py`
  (`register_mcp_scope`, `mcp_scopes`, `expand_scopes`), `models.py`, `metadata.py`, `uri.py`.
- P2 — `server.py` (authlib wiring: request adapter, client model, grants, revocation,
  registration, `iss`), `cimd.py` (SSRF-guarded fetch pinned to the vetted address, cache),
  `flow.py` (pending request, browser cookie, session user, OAuth state, callback hook), `rest.py`
  (`authorize`, `continue`, `consent`, `token`, `revoke`, `register`, `introspect`, `grants`),
  `pages.py` + `templates/` (Jinja2, autoescaped, CSP, no framing).
- P3 — `resource.py` (`GirderMCPServer`, `IntrospectionVerifier`), `examples/whoami_server.py`,
  `examples/Dockerfile`.
- P4 — `ScopeChallenge` in `resource.py`; revocation per chain (`chainId`); the Back fix.
- P5 — `web_client/` (Connected apps tab, admin page), `GET /mcp_auth/status`, grant listing
  with `clientHost` and `scopeNames`, the allowlist check as `settings.continue_allowlist_problem`.
- P6 (so far) — `ratelimit.py` and `mcp_auth_rate`; `authorize_rate_limit`, `proxy_count`;
  `/token` and `/revoke` fetch no uncached `client_id`; `models.remove_unused_clients` covering
  CIMD; `ratelimit.audit` and the events it logs; `ratelimit.mask_secrets` on `auditLogger`;
  the `__Host-` browser cookie (R13).
- D25 — `mcp_auth.client_hosts` (`settings.client_allowed`, `settings.dcr_enabled`,
  `plugin.disconnect_unlisted_clients`, `cimd.client_host`), its field on the admin page.

## What was verified, and how

All read or measured against `girder/girder` master (≥ v5.0.26) on 2026-12-08.

| claim | evidence |
|---|---|
| Girder accepts tokens only via `?token=`, `Girder-Token` header, or (opt-in) cookie | `girder/api/rest.py:152-176` |
| A token lacking `USER_AUTH` authenticates only where the endpoint lists its scope; unscoped endpoints default to `USER_AUTH` and see no user | `rest.py:198-210`, `:713-737`, `:957` |
| `createToken` accepts fractional `days` | `girder/models/token.py:26-58` |
| `Token().load` does not check expiry; TTL index on `expires` | `token.py:16-18`; `rest.py:173-176` vs `:198` |
| Core folder/item/file/user-me endpoints accept narrow scopes | `@access` lines in `girder/api/v1/{folder,item,file,user}.py` |
| `girder_jobs` cancel/delete are `USER_AUTH`-only; list/get accept `REST_LIST_JOB_TOKEN_SCOPE` | `plugins/jobs/girder_jobs/job_rest.py:28,107,169,195` |
| `ALLOWED_REDIRECTS` is stock Girder from v5.0.25 | `git tag --contains 9c64073ce` |
| `GET /oauth/provider` returns JSON; callback mints a `USER_AUTH` token, sets it as the `girderToken` cookie, appends `?girderToken=` | `girder_oauth/rest.py:136-170`, `:227-237` |
| `oauth.auth_callback.after` carries `user`; `preventDefault()` redirects without minting a token | `girder_oauth/rest.py:219-225` |
| `_add_qparam_to_url` mangles existing query parameters | ran it on `…/continue?request=abc&x=1` → `request=%5B%27abc%27%5D&x=%5B%271%27%5D&girderToken=TOK` |
| `info['serverRoot']` is the CherryPy tree at `/` | `girder/utility/server.py:83-109` |
| Disabled status is checked only by `verifyLogin`, not per request | `models/user.py:439-445`; `rest.py:181-210` |
| Removing a user deletes their `Token`s | `models/user.py:238-241` |

P0.1 sources, read 2026-12-14:

| claim | evidence |
|---|---|
| 2026-07-28 authorization requirements (PRM, discovery order, CIMD/DCR, 8707, PKCE, step-up, rotation, `iss`, consent host display) | `modelcontextprotocol.io/specification/2026-07-28/basic/authorization` and its sub-pages (discovery, client-registration, security-considerations); changelog: DCR deprecated (PR #2858), `iss` (SEP-2468), `application_type` (SEP-837), credential binding (SEP-2352) |
| claude.ai: CIMD only with both metadata flags; redirect `https://claude.ai/api/mcp/auth_callback`; first `authorization_servers` entry only; refresh behaviour; timeouts; public 443 | `claude.com/docs/connectors/building/authentication.md`; `claude.com/docs/connectors/custom/add-unlisted`; support article 11175166 |
| Claude Code CIMD document: `redirect_uris` `http://localhost/callback`, `http://127.0.0.1/callback`; `grant_types` include `refresh_token`; auth method `none` | fetched `https://claude.ai/oauth/claude-code-client-metadata` |
| Claude Code: random callback port, `--callback-port`, `--client-id`; refresh-on-401 then one retry | `code.claude.com/docs/en/mcp` |
| TS SDK client: CIMD only if AS advertises it and a `clientMetadataUrl` is set, else DCR; `resource` from PRM on authorize + token; `iss` check; step-up with 1 retry; discovery URL order | `modelcontextprotocol/typescript-sdk@afbf9de` `packages/client/src/client/auth.ts:1352-1380,1533-1565,1869-1914`, `streamableHttp.ts:44,249-269` |
| Inspector: DCR by default, CIMD URL user-configured; redirect URIs; `application_type: native` | `modelcontextprotocol/inspector@e2a07b2` `core/auth/providers.ts:437-470`, `core/auth/node/runner-oauth-callback.ts`, `core/client/config-parse.ts:175` |
| af-mcp-platform runs CIMD-only and documents claude.ai and Claude Code as working | `maniaclab/af-mcp-platform@478c279` `broker/src/af_mcp_broker/api/mcp_oauth.py`, `docs/connecting-a-client.md` |
| authlib 1.9.11 coverage and gaps (P0.5) | `spikes/p0_5_authlib.py`, 22/22; authlib source `oauth2/rfc7636/challenge.py:69-90` (PKCE lets a missing challenge through `/authorize`), `rfc7591/endpoint.py:145-149` (always a secret), `rfc9207/parameter.py:24-34` (needs `.location`), `rfc6749/requests.py:67-85` (`payload` unset), no `rfc8707`/CIMD module |
| Girder lets a handler set status, re-raises `HTTPRedirect`; ASGI bridge is WSGI pass-through | `girder/api/rest.py:641-700`, `girder/asgi.py:17-60` (`girder` @ `3a3f4e3f0`) |
