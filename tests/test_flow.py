"""P2: the authorization code flow end to end, through Girder's real OAuth callback."""

import pytest
from girder.constants import TokenScope
from girder.models.setting import Setting
from girder.models.token import Token
from girder.models.user import User
from girder_oauth.rest import OAuth

from girder_mcp_auth.models import McpAuthRequest, McpGrant, McpRefreshToken
from girder_mcp_auth.settings import PluginSettings

from .conftest import (
    API,
    CLI_CLIENT,
    CLI_REDIRECT,
    ISSUER,
    RESOURCE,
    WEB_CLIENT,
    WEB_REDIRECT,
    Browser,
    body,
    exchange,
    latest_request_id,
    pkce,
    query,
    token_request,
)

pytestmark = [pytest.mark.plugin('mcp_auth'), pytest.mark.usefixtures('enabled', 'cimd')]


def session_tokens(user):
    return Token().find({'userId': user['_id'], 'scope': TokenScope.USER_AUTH}).count()


def test_provider_login_consent_and_tokens(server, user, provider):
    browser = Browser(server)
    resp = browser.authorize()
    # One provider enabled: straight to it, with the OAuth plugin's state format.
    assert resp.status_int == 302
    assert resp.headers['Location'].startswith('https://idp.example/authorize?state=')

    before = session_tokens(user)
    resp = browser.provider_callback(resp.headers['Location'], user['login'])
    assert resp.status_int in (302, 303)
    assert '/mcp_auth/continue/' in resp.headers['Location']
    # D8: the login minted no Girder session token and set no session cookie.
    assert session_tokens(user) == before
    assert 'girderToken' not in resp.cookie
    assert 'girderToken=' not in resp.headers['Location']

    page = browser.follow(browser.follow(resp))
    assert page.status_int == 200
    html = body(page)
    assert 'Example CLI' in html and 'Read your data' in html
    assert 'runs on your own computer' in html  # loopback warning (D19)
    assert f'Returns to: <code>{CLI_REDIRECT}</code>' in html  # the full URI, port included
    assert page.headers['X-Frame-Options'] == 'DENY'

    resp = browser.consent(page)
    assert resp.headers['Location'].startswith(CLI_REDIRECT + '?')
    params = query(resp)
    assert params['state'] == 'xyz'
    assert params['iss'] == ISSUER  # D17

    tokens = exchange(server, browser, resp, resource=RESOURCE)
    assert tokens.status_int == 200, tokens.json
    assert tokens.json['token_type'] == 'Bearer'
    assert tokens.json['scope'] == 'core.data.read'
    assert tokens.json['expires_in'] == 3600
    access = Token().load(tokens.json['access_token'], force=True, objectId=False)
    assert access['scope'] == ['core.data.read']
    assert access['mcp']['resource'] == RESOURCE
    assert access['mcp']['clientId'] == CLI_CLIENT

    introspected = server.request('/mcp_auth/introspect', token=access['_id']).json
    assert introspected['active'] is True
    assert introspected['aud'] == RESOURCE

    # The narrow token reads data but is anonymous to user_auth endpoints (D3).
    assert (
        server.request(
            '/folder',
            params={'parentType': 'user', 'parentId': str(user['_id'])},
            token=access['_id'],
        ).status_int
        == 200
    )
    assert server.request('/user/me', token=access['_id']).json is None


def test_existing_web_session_skips_the_provider(server, user, provider):
    session = Token().createToken(user)
    browser = Browser(server, {'girderToken': session['_id']})
    resp = browser.authorize()
    assert resp.status_int == 302
    assert '/mcp_auth/consent/' in resp.headers['Location']
    redirect = browser.consent(browser.follow(resp))
    assert exchange(server, browser, redirect).status_int == 200
    # The user's web session survives (D8).
    assert Token().load(session['_id'], force=True, objectId=False) is not None


def test_login_link_completed_in_another_browser_is_refused(server, user, provider):
    """D14: an attacker sends their sign-in link to a victim who is signed in at the provider."""
    attacker = Browser(server)
    providerUrl = attacker.authorize().headers['Location']
    requestId = latest_request_id()

    victim = Browser(server)
    resp = victim.provider_callback(providerUrl, user['login'])
    assert '/mcp_auth/continue/' in resp.headers['Location']
    assert McpAuthRequest().findOne({'_id': requestId})['userId'] is None
    assert victim.follow(resp).status_int == 403  # not the browser that started it

    # The attacker's browser started it, but the request was poisoned.
    assert attacker.get(f'/mcp_auth/consent/{requestId}').status_int == 403
    assert attacker.get(f'/mcp_auth/continue/{requestId}').status_int == 403


def test_state_format_is_the_oauth_plugins(server, provider):
    browser = Browser(server)
    state = browser.authorize().headers['Location'].split('state=')[1]
    requestId = latest_request_id()
    # The OAuth plugin's own parser accepts it and finds our continue URL.
    assert OAuth()._validateCsrfToken(state) == f'{API}/continue/{requestId}'


def test_one_cookie_per_browser(server, user, provider):
    """D14 without a cookie bomb: many sign-ins from one browser share one cookie, and each
    still completes."""
    Setting().set('oauth.providers_enabled', [])
    browser = Browser(server)
    requests = []
    for _ in range(5):
        browser.authorize()
        requests.append(latest_request_id())
    assert [name for name in browser.cookies if 'mcp_auth' in name] == ['__Host-mcp_auth_browser']
    browser.cookies['girderToken'] = Token().createToken(user)['_id']
    for requestId in requests:
        assert '/consent/' in browser.get(f'/mcp_auth/continue/{requestId}').headers['Location']


def test_browser_cookie_is_host_only_on_an_https_issuer(server, provider):
    """The test server speaks plain http, like Girder behind a TLS-terminating proxy. The
    __Host- prefix needs Secure and Path=/ (R13)."""
    morsel = Browser(server).authorize().cookie['__Host-mcp_auth_browser']
    assert morsel['secure'] and morsel['httponly'] and morsel['samesite'] == 'Lax'
    assert morsel['path'] == '/' and not morsel['domain']


def test_plain_http_loopback_issuer_keeps_the_bare_cookie(server, user, provider):
    """Browsers refuse __Host- without Secure; local development on http still signs in."""
    Setting().set(PluginSettings.ISSUER, 'http://localhost:8080')
    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    resp = browser.authorize()
    morsel = resp.cookie['mcp_auth_browser']
    assert not morsel['secure'] and morsel['path'] == '/'
    assert browser.follow(resp).status_int == 200  # the consent page: same browser


def test_client_name_never_stands_alone(server, user, cimd):
    """R4: a CIMD client may call itself anything; the page shows whose domain vouches for it."""
    spoof = 'https://evil.example/meta'
    cimd[spoof] = {
        'client_id': spoof,
        'client_name': 'Claude',
        'redirect_uris': ['https://evil.example/cb'],
        'token_endpoint_auth_method': 'none',
    }
    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    html = body(browser.follow(browser.authorize(client=spoof, redirect='https://evil.example/cb')))
    assert '<strong>Claude</strong>' in html
    assert 'from <strong>evil.example</strong>' in html
    assert 'unverified' not in html


def test_chooser_with_several_providers(server, user, provider):
    Setting().set('oauth.providers_enabled', ['fake', 'google'])
    Setting().set('oauth.google_client_id', 'g')
    page = Browser(server).authorize()
    assert page.status_int == 200
    html = body(page)
    assert 'Sign in with Fake' in html and 'Sign in with Google' in html
    assert 'continue with that session' in html


def test_password_user_continues_with_session(server, user, provider):
    Setting().set('oauth.providers_enabled', [])
    browser = Browser(server)
    page = browser.authorize()
    assert 'No sign-in provider' in body(page)
    requestId = latest_request_id()
    assert browser.get(f'/mcp_auth/continue/{requestId}').status_int == 403
    browser.cookies['girderToken'] = Token().createToken(user)['_id']
    assert '/consent/' in browser.get(f'/mcp_auth/continue/{requestId}').headers['Location']


@pytest.mark.parametrize(
    ('overrides', 'reason'),
    [
        ({'redirect_uri': 'https://evil.example/cb'}, 'redirect not declared'),
        ({'redirect_uri': 'http://localhost:1/other'}, 'loopback with another path'),
        ({'client_id': 'https://unknown.example/meta'}, 'CIMD fetch fails'),
        ({'client_id': 'no-such-client'}, 'unknown DCR client'),
    ],
)
def test_untrusted_redirect_errors_stay_here(server, overrides, reason):
    resp = Browser(server).authorize(**overrides)
    assert resp.status_int in (400, 401), reason
    assert 'Location' not in resp.headers
    assert resp.headers['Content-Type'].startswith('text/html')


@pytest.mark.parametrize(
    ('overrides', 'error'),
    [
        ({'code_challenge': None, 'code_challenge_method': None}, 'invalid_request'),
        ({'code_challenge_method': 'plain'}, 'invalid_request'),
        ({'scope': None}, 'invalid_scope'),
        ({'scope': 'core.user_auth'}, 'invalid_scope'),
        ({'scope': 'core.data.own'}, 'invalid_scope'),  # not offered by default
        ({'resource': 'https://other.example/mcp'}, 'invalid_target'),
        ({'resource': None}, 'invalid_target'),  # required, even with one resource server (D18)
        ({'response_type': 'token'}, 'unsupported_response_type'),
    ],
)
def test_errors_redirect_to_the_client_after_sign_in(server, user, provider, overrides, error):
    """Not before: an anonymous redirect would let any registered client use Girder as an
    open redirector (RFC 9700 §4.11.2)."""
    browser = Browser(server)
    resp = browser.sign_in(user['login'], **overrides)
    assert resp.status_int == 302, body(resp)
    params = query(resp)
    assert params['error'] == error
    assert params['iss'] == ISSUER
    assert params['state'] == 'xyz'


@pytest.mark.parametrize('overrides', [{'scope': 'core.user_auth'}, {'response_type': 'token'}])
def test_errors_wait_for_sign_in(server, overrides):
    resp = Browser(server).authorize(**overrides)
    assert resp.status_int == 200, body(resp)  # the sign-in page, not a redirect to the client
    assert 'Sign in' in body(resp)


def test_deny(server, user, provider):
    browser = Browser(server)
    resp = browser.authorize()
    page = browser.follow(
        browser.follow(browser.provider_callback(resp.headers['Location'], user['login']))
    )
    params = query(browser.consent(page, decision='deny'))
    assert params['error'] == 'access_denied'
    assert params['iss'] == ISSUER
    assert McpGrant().find().count() == 0


def test_consent_post_needs_the_form_token(server, user, provider):
    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    resp = browser.authorize()
    path = resp.headers['Location'].split('/api/v1', 1)[1]
    forged = browser.get(path, {'csrf': 'nope', 'decision': 'allow'}, method='POST')
    assert forged.status_int == 403


def test_remembered_grant_skips_consent_after_a_provider_login(server, user, provider):
    web = {'client': WEB_CLIENT, 'redirect': WEB_REDIRECT}
    first = Browser(server).login_and_consent(user['login'], **web)
    assert first.headers['Location'].startswith(WEB_REDIRECT)

    again = Browser(server).login_and_consent(user['login'], **web)
    assert 'code' in query(again)  # no consent page this time

    # The browser's session picked the account, maybe a stale one: ask, offering another (D8).
    session = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    page = session.sign_in(user['login'], **web)
    assert page.status_int == 200
    assert f'Not {user["login"]}?' in body(page)

    page = Browser(server).sign_in(user['login'], scope='core.data.write', **web)
    assert page.status_int == 200  # more scope: ask again

    Browser(server).login_and_consent(user['login'])
    assert Browser(server).sign_in(user['login']).status_int == 200  # loopback: always ask


def test_code_is_single_use_and_bound(server, user, provider):
    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    redirect = browser.login_and_consent(user['login'])
    wrong = exchange(server, browser, redirect, resource='https://other.example/mcp')
    assert wrong.json['error'] == 'invalid_target'
    # The failed attempt spent the code.
    assert exchange(server, browser, redirect).json['error'] == 'invalid_grant'

    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    redirect = browser.login_and_consent(user['login'])
    browser.verifier, verifier = 'x' * 50, browser.verifier
    assert exchange(server, browser, redirect).json['error'] == 'invalid_grant'
    # A wrong PKCE verifier spends the code too.
    browser.verifier = verifier
    assert exchange(server, browser, redirect).json['error'] == 'invalid_grant'


def test_code_needs_its_verifier(server, user, provider):
    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    redirect = browser.login_and_consent(user['login'])
    resp = token_request(
        server,
        grant_type='authorization_code',
        code=query(redirect)['code'],
        client_id=CLI_CLIENT,
        redirect_uri=CLI_REDIRECT,
    )
    assert resp.json['error'] == 'invalid_request'


def test_code_issued_before_disconnect_is_refused(server, user, provider):
    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    redirect = browser.login_and_consent(user['login'])
    grant = McpGrant().findOne()
    server.request(f'/mcp_auth/grants/{grant["_id"]}', method='DELETE', user=user)

    assert exchange(server, browser, redirect).json['error'] == 'invalid_grant'
    # Nothing outlives the grant: no chain the user can no longer see.
    assert McpRefreshToken().find().count() == 0
    assert Token().find({'mcp.grantId': grant['_id']}).count() == 0


def issue_tokens(server, user):
    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    return exchange(server, browser, browser.login_and_consent(user['login'])).json


def refresh(server, token, client=CLI_CLIENT):
    return token_request(server, grant_type='refresh_token', refresh_token=token, client_id=client)


def during_refresh(monkeypatch, action):
    """Run ``action`` once inside the next refresh, after its token is checked and before the
    new tokens are saved: a deterministic stand-in for a concurrent request."""
    from girder_mcp_auth import server as oauth

    authenticate_user = oauth.RefreshTokenGrant.authenticate_user
    results = []

    def interleaved(self, refresh_token):
        if not results:
            results.append(action())
        return authenticate_user(self, refresh_token)

    monkeypatch.setattr(oauth.RefreshTokenGrant, 'authenticate_user', interleaved)
    return results


def test_refresh_rotates_and_reuse_revokes_the_grant(server, user, provider):
    tokens = issue_tokens(server, user)
    second = refresh(server, tokens['refresh_token'])
    assert second.status_int == 200
    assert second.json['refresh_token'] != tokens['refresh_token']
    assert second.json['access_token'] != tokens['access_token']

    reuse = refresh(server, tokens['refresh_token'])
    assert reuse.json['error'] == 'invalid_grant'
    # The whole grant is gone, including the newest pair (D5).
    assert refresh(server, second.json['refresh_token']).json['error'] == 'invalid_grant'
    assert Token().findOne({'_id': second.json['access_token']}) is None
    assert McpGrant().find().count() == 0


def test_racing_refreshes_cannot_both_succeed(server, user, provider, monkeypatch):
    """D5: a stolen refresh token used at the same moment as the client's must not fork."""
    from girder_mcp_auth import server as oauth

    tokens = issue_tokens(server, user)
    form = {
        'grant_type': 'refresh_token',
        'refresh_token': tokens['refresh_token'],
        'client_id': CLI_CLIENT,
    }
    racing = during_refresh(
        monkeypatch,
        lambda: oauth.build_server().create_token_response(
            oauth.GirderOAuth2Request('POST', f'{API}/token', form=form)
        ),
    )
    first = token_request(server, **form)

    # The racer sees a spent token and revokes the grant; the first then finds it gone.
    assert racing[0].body['error'] == 'invalid_grant'
    assert first.json['error'] == 'invalid_grant'
    assert McpGrant().find().count() == 0
    assert McpRefreshToken().find().count() == 0
    assert Token().find({'mcp': {'$exists': True}}).count() == 0


def test_refresh_racing_a_disconnect_leaves_nothing(server, user, provider, monkeypatch):
    from girder_mcp_auth.server import revoke_grants

    tokens = issue_tokens(server, user)
    grantId = McpGrant().findOne()['_id']
    during_refresh(monkeypatch, lambda: revoke_grants([grantId]))

    assert refresh(server, tokens['refresh_token']).json['error'] == 'invalid_grant'
    assert McpRefreshToken().find().count() == 0
    assert Token().find({'mcp.grantId': grantId}).count() == 0


def test_refresh_is_bound_to_its_client(server, user, provider):
    tokens = issue_tokens(server, user)
    assert refresh(server, tokens['refresh_token'], client=WEB_CLIENT).status_int == 400


def test_disabled_user_cannot_refresh(server, user, provider):
    tokens = issue_tokens(server, user)
    user['status'] = 'disabled'
    User().save(user)
    assert refresh(server, tokens['refresh_token']).json['error'] == 'invalid_grant'
    assert McpGrant().find().count() == 0  # D16: the grant is revoked


def test_admins_are_refused_unless_allowed(server, admin, provider):
    """D20: an admin's token reaches every folder on the site, whatever its scopes."""
    browser = Browser(server, {'girderToken': Token().createToken(admin)['_id']})
    page = browser.follow(browser.authorize())
    assert page.status_int == 200
    assert f'signed in to this site as <strong>{admin["login"]}</strong>' in body(page)
    params = query(browser.consent(page, decision='deny'))
    assert params['error'] == 'access_denied'
    assert 'Administrators' in params['error_description']
    # The client learns the refusal, not whose account it was: it was never approved.
    assert admin['login'] not in params['error_description']
    assert McpGrant().find().count() == 0

    Setting().set(PluginSettings.ALLOW_ADMINS, True)
    tokens = issue_tokens(server, admin)
    access = tokens['access_token']
    assert server.request('/mcp_auth/introspect', token=access).json['active'] is True

    # Turning it off again ends existing connections.
    Setting().set(PluginSettings.ALLOW_ADMINS, False)
    assert server.request('/mcp_auth/introspect', token=access).json == {'active': False}
    assert refresh(server, tokens['refresh_token']).json['error'] == 'invalid_grant'
    assert McpGrant().find().count() == 0


def test_another_account(server, user, admin, provider):
    """The browser's session picked an account; the user signs in as someone else instead."""
    browser = Browser(server, {'girderToken': Token().createToken(admin)['_id']})
    refused = browser.follow(browser.authorize())  # the admin page offers it (D20)
    resp = browser.consent(refused, decision='switch')
    assert resp.headers['Location'].startswith(
        'https://idp.example/'
    )  # one provider: straight there
    page = browser.follow(
        browser.follow(browser.provider_callback(resp.headers['Location'], user['login']))
    )
    assert f'act as <strong>{user["login"]}</strong>' in body(page)
    assert f'Not {user["login"]}?' in body(page)  # the consent page offers it too
    redirect = browser.consent(page)
    assert exchange(server, browser, redirect).status_int == 200
    assert McpGrant().findOne()['userId'] == user['_id']


def test_back_to_consent_after_another_account_signs_in_again(server, user, admin, provider):
    """Back from the provider after "Use another account" is no dead end (seen in P4)."""
    browser = Browser(server, {'girderToken': Token().createToken(admin)['_id']})
    refused = browser.follow(browser.authorize())
    browser.consent(refused, decision='switch')
    resp = browser.get(f'/mcp_auth/consent/{latest_request_id()}')
    assert resp.status_int == 302
    assert resp.headers['Location'].startswith('https://idp.example/')


@pytest.mark.parametrize('providers', [[], ['fake']])
def test_declined_session_is_not_taken_again(server, user, admin, provider, providers):
    """The browser's session, still the declined account, is not taken again: a password user
    signs in to the site as another account and continues with that session."""
    Setting().set('oauth.providers_enabled', providers)
    browser = Browser(server, {'girderToken': Token().createToken(admin)['_id']})
    refused = browser.follow(browser.authorize())
    browser.consent(refused, decision='switch')
    browser.consent(refused, decision='switch')  # again, say after Back: still declined
    requestId = latest_request_id()

    again = browser.get(f'/mcp_auth/continue/{requestId}')
    assert again.status_int == 200
    assert f'still signed in to this site as <strong>{admin["login"]}</strong>' in body(again)

    browser.cookies['girderToken'] = Token().createToken(user)['_id']  # signed in as the user
    page = browser.follow(browser.get(f'/mcp_auth/continue/{requestId}'))
    assert f'act as <strong>{user["login"]}</strong>' in body(page)


def test_declined_account_from_the_provider_is_asked_again(server, user, provider):
    """The provider, still signed in as the declined account, hands it back: no remembered grant
    connects it without the page."""
    web = {'client': WEB_CLIENT, 'redirect': WEB_REDIRECT}
    Browser(server).login_and_consent(user['login'], **web)  # a remembered grant
    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    resp = browser.consent(browser.sign_in(user['login'], **web), decision='switch')
    page = browser.follow(
        browser.follow(browser.provider_callback(resp.headers['Location'], user['login']))
    )
    assert page.status_int == 200
    assert f'Not {user["login"]}?' in body(page)


def test_refresh_lifetime_is_capped(server, user, provider):
    from girder_mcp_auth.server import hash_secret

    tokens = issue_tokens(server, user)
    doc = McpRefreshToken().findOne({'tokenHash': hash_secret(tokens['refresh_token'])})
    assert (doc['expires'] - doc['created']).days in (29, 30)
    assert doc['chainStarted'] <= doc['created']


def test_revocation(server, user, provider):
    tokens = issue_tokens(server, user)
    resp = server.request(
        '/mcp_auth/revoke',
        method='POST',
        params={'token': tokens['access_token'], 'client_id': CLI_CLIENT},
    )
    assert resp.status_int == 200
    assert Token().findOne({'_id': tokens['access_token']}) is None
    assert refresh(server, tokens['refresh_token']).json['error'] == 'invalid_grant'
    # Unknown tokens are not an error (RFC 7009 §2.2).
    unknown = server.request(
        '/mcp_auth/revoke', method='POST', params={'token': 'nope', 'client_id': CLI_CLIENT}
    )
    assert unknown.status_int == 200


def test_revoking_old_tokens_spares_a_new_sign_in(server, user, provider):
    """A client that signs in again (say, for more scopes) revokes its old tokens; the new ones,
    under the same grant, keep working (seen with Claude Code in P4)."""
    old = issue_tokens(server, user)
    new = issue_tokens(server, user)
    for token in (old['access_token'], old['refresh_token']):
        revoke = {'token': token, 'client_id': CLI_CLIENT}
        assert server.request('/mcp_auth/revoke', method='POST', params=revoke).status_int == 200
    assert Token().findOne({'_id': old['access_token']}) is None
    assert Token().findOne({'_id': new['access_token']}) is not None
    assert refresh(server, new['refresh_token']).status_int == 200


def test_tokens_from_before_chains(server, user, provider):
    """Tokens issued before chains have no chainId: a refresh starts one, and revoking one spares
    chains started since."""
    old = issue_tokens(server, user)
    Token().update({'_id': old['access_token']}, {'$unset': {'mcp.chainId': ''}})
    McpRefreshToken().update({}, {'$unset': {'chainId': ''}})
    new = issue_tokens(server, user)
    revoke = {'token': old['access_token'], 'client_id': CLI_CLIENT}
    assert server.request('/mcp_auth/revoke', method='POST', params=revoke).status_int == 200
    assert Token().findOne({'_id': new['access_token']}) is not None

    older = issue_tokens(server, user)
    McpRefreshToken().update({}, {'$unset': {'chainId': ''}})
    resp = refresh(server, older['refresh_token'])
    assert resp.status_int == 200
    assert Token().findOne({'_id': resp.json['access_token']})['mcp']['chainId'] is not None


def test_grants_list_and_disconnect(server, user, provider):
    tokens = issue_tokens(server, user)
    grants = server.request('/mcp_auth/grants', user=user).json
    assert len(grants) == 1
    assert grants[0]['clientName'] == 'Example CLI'
    assert grants[0]['clientHost'] == 'cli.example'  # the name never stands alone (R4)
    assert grants[0]['resourceName'] == 'Example MCP'
    assert grants[0]['scopeNames'] == ['Read your data']
    # An MCP token cannot manage grants.
    assert server.request('/mcp_auth/grants', token=tokens['access_token']).status_int == 401

    resp = server.request(f'/mcp_auth/grants/{grants[0]["_id"]}', method='DELETE', user=user)
    assert resp.status_int == 200
    assert Token().findOne({'_id': tokens['access_token']}) is None
    assert server.request('/mcp_auth/grants', user=user).json == []


def test_removing_a_user_removes_their_grants(server, user, provider):
    issue_tokens(server, user)
    User().remove(user)
    assert McpGrant().find().count() == 0
    assert McpRefreshToken().find().count() == 0


def test_provider_error_redirects_to_client(server, user, provider):
    browser = Browser(server)
    browser.authorize()
    requestId = latest_request_id()
    resp = browser.get(f'/mcp_auth/continue/{requestId}', {'error': 'Account disabled.'})
    assert query(resp)['error'] == 'access_denied'


def test_repeated_parameters_are_refused(server, user, provider):
    """RFC 6749 §3.1, which Girder core enforces on every endpoint; pinned because the request
    adapter relies on it to read one value per parameter."""
    _, challenge = pkce()
    params = [
        ('response_type', 'code'),
        ('client_id', CLI_CLIENT),
        ('redirect_uri', CLI_REDIRECT),
        ('state', 'xyz'),
        ('scope', 'core.data.read'),
        ('code_challenge', challenge),
        ('code_challenge_method', 'S256'),
        ('resource', RESOURCE),
        ('client_id', WEB_CLIENT),
    ]
    resp = Browser(server).get('/mcp_auth/authorize', params)
    assert resp.status_int == 400
    assert 'Location' not in resp.headers  # the redirect URI cannot be trusted yet

    tokens = issue_tokens(server, user)
    for endpoint, form in [
        ('revoke', [('token', tokens['access_token']), ('token', 'other')]),
        ('token', [('grant_type', 'refresh_token')] + [('refresh_token', 'a')] * 2),
    ]:
        resp = server.request(
            f'/mcp_auth/{endpoint}', method='POST', params=[*form, ('client_id', CLI_CLIENT)]
        )
        assert resp.status_int == 400
        assert 'multiple times' in resp.json['message']
    assert Token().findOne({'_id': tokens['access_token']}) is not None


def test_removed_resource_server_stops_its_tokens(server, user, provider):
    tokens = issue_tokens(server, user)
    Setting().set(
        PluginSettings.RESOURCE_SERVERS, [{'url': 'https://other.example/mcp', 'name': 'Other'}]
    )
    access = tokens['access_token']
    assert server.request('/mcp_auth/introspect', token=access).json == {'active': False}
    assert refresh(server, tokens['refresh_token']).json['error'] == 'invalid_grant'


def test_withdrawn_scope_makes_refresh_sign_in_again(server, user, provider):
    """Clients treat only invalid_grant as "sign in again"; a Girder 400 would strand them."""
    Setting().set(PluginSettings.ALLOW_DATA_OWN, True)
    browser = Browser(server, {'girderToken': Token().createToken(user)['_id']})
    redirect = browser.login_and_consent(user['login'], scope='core.data.own')
    tokens = exchange(server, browser, redirect).json
    Setting().set(PluginSettings.ALLOW_DATA_OWN, False)
    assert refresh(server, tokens['refresh_token']).json['error'] == 'invalid_grant'


def test_endpoints_off_without_an_issuer(server, user, make_mcp_token):
    Setting().set(PluginSettings.ISSUER, '')
    token = make_mcp_token(user)
    assert server.request('/mcp_auth/introspect', token=token['_id']).json == {'active': False}
    assert token_request(server, grant_type='refresh_token').status_int == 404
    assert (
        server.request('/mcp_auth/revoke', method='POST', params={'token': 'x'}).status_int == 404
    )


def test_flow_endpoints_404_when_disabled(server):
    Setting().set(PluginSettings.ENABLED, False)
    assert Browser(server).authorize().status_int == 404
    assert token_request(server, grant_type='refresh_token').status_int == 404
