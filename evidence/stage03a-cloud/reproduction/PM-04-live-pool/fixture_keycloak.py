"""One-time Keycloak realm for the PM-04 integration probe."""
import base64
from contextlib import contextmanager
import hashlib
import html.parser
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

IDP = 'https://127.0.0.1:3547'
ISSUER = IDP + '/realms/pm04-synthetic'
CALLBACK = 'https://127.0.0.1:3548/oidc/pm04/probe'
USER_ID = '53d8223a-8842-4235-a0cc-9f91da2dea51'
OTHER_USER_ID = 'ac67e098-b3dc-462a-88f7-3b0d1b63af2e'


class LoginForm(html.parser.HTMLParser):
    action = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == 'form' and values.get('id') == 'kc-form-login':
            self.action = values.get('action')


class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        location = urllib.parse.urlsplit(newurl)
        if location._replace(query='', fragment='').geturl() == CALLBACK:
            return None
        if not newurl.startswith(ISSUER + '/'):
            raise RuntimeError('Unexpected OIDC redirect target')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode()


@contextmanager
def identity(root, source, tools, java):
    spec = json.loads((source/'infra/config/pm01-keycloak-candidate.json').read_text())
    human, introspection = spec['humanClient'], spec['introspectionClient']
    password, other_password, client_secret = (secrets.token_hex(24) for _ in range(3))
    human.update(enabled=True, redirectUris=[CALLBACK], webOrigins=[])
    # This disposable client needs a refresh token solely to exercise Keycloak's own logout endpoint.
    human['attributes']['use.refresh.tokens'] = 'true'
    introspection.update(enabled=True, secret=client_secret)
    realm = dict(realm='pm04-synthetic', enabled=True, sslRequired='all', accessTokenLifespan=300,
                 clients=[human, introspection], users=[
                     dict(id=uid, username=username, enabled=True, firstName='Synthetic', lastName='Fixture',
                          emailVerified=True, email=username+'@example.invalid',
                          credentials=[dict(type='password', value=pw)])
                     for uid, username, pw in ((USER_ID, 'pm04-fixture', password),
                                               (OTHER_USER_ID, 'pm04-other', other_password))
                 ])
    kc = root/'keycloak'
    shutil.copytree(tools/'keycloak/keycloak-26.8.4', kc)
    folder = kc/'data/import'
    folder.mkdir(parents=True, exist_ok=True)
    (folder/'realm.json').write_text(json.dumps(realm))
    env = {**os.environ, 'JAVA_HOME': str(java.parent)}
    with (root/'keycloak.log').open('wb') as log:
        child = subprocess.Popen([str(kc/'bin/kc.sh'), 'start', '--db=dev-mem', '--cache=local',
                                  '--import-realm', '--http-enabled=false', '--http-host=127.0.0.1',
                                  '--https-port=3547', '--hostname='+IDP,
                                  '--https-certificate-file='+str(root/'server.crt'),
                                  '--https-certificate-key-file='+str(root/'server.key')],
                                 env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                 urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=root/'server.crt')),
                 urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), Redirect())
        endpoint = ISSUER+'/protocol/openid-connect/'
        for _ in range(220):
            if child.poll() is not None:
                raise RuntimeError('Disposable Keycloak exited before readiness')
            try:
                with opener.open(ISSUER+'/.well-known/openid-configuration', timeout=2) as response:
                    discovery = json.load(response)
                break
            except urllib.error.URLError:
                time.sleep(1)
        else:
            raise RuntimeError('Disposable Keycloak readiness timeout')
        assert discovery['issuer'] == ISSUER and 'S256' in discovery['code_challenge_methods_supported']
        assert discovery['jwks_uri'] == endpoint+'certs'
        with opener.open(discovery['jwks_uri'], timeout=5) as response:
            key = next(k for k in json.load(response)['keys'] if k.get('use')=='sig' and k.get('alg')=='RS256')

        def login_as(username, pw, uid):
            login = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                     urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=root/'server.crt')),
                     urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), Redirect())
            verifier, state = b64(secrets.token_bytes(48)), secrets.token_hex(20)
            query = urllib.parse.urlencode(dict(client_id=human['clientId'], redirect_uri=CALLBACK,
                    response_type='code', scope='openid', state=state, code_challenge_method='S256',
                    code_challenge=b64(hashlib.sha256(verifier.encode()).digest())))
            with login.open(endpoint+'auth?'+query, timeout=15) as response:
                form = LoginForm()
                form.feed(response.read().decode())
                action = urllib.parse.urljoin(response.url, form.action or '')
            assert form.action and action.startswith(ISSUER+'/login-actions/')
            try:
                with login.open(action, urllib.parse.urlencode(dict(username=username, password=pw,
                                                                    credentialId='')).encode(), timeout=15):
                    raise RuntimeError('No authorization-code callback')
            except urllib.error.HTTPError as exc:
                assert exc.code in (302,303)
                redirect = urllib.parse.urlsplit(exc.headers['Location'])
                assert redirect._replace(query='', fragment='').geturl() == CALLBACK
                returned = urllib.parse.parse_qs(redirect.query)
            assert returned['state'] == [state]
            payload = urllib.parse.urlencode(dict(grant_type='authorization_code', client_id=human['clientId'],
                       redirect_uri=CALLBACK, code=returned['code'][0], code_verifier=verifier)).encode()
            with login.open(endpoint+'token', payload, timeout=15) as response:
                tokens = json.load(response)
            claims = json.loads(base64.urlsafe_b64decode(tokens['access_token'].split('.')[1]+'==='))
            assert claims['iss'] == ISSUER and claims['sub'] == uid
            return tokens, claims

        tokens, claims = login_as('pm04-fixture', password, USER_ID)
        other, other_claims = login_as('pm04-other', other_password, OTHER_USER_ID)
        config = dict(issuer=ISSUER, human=human['clientId'], audience=spec['oaPm01']['audience'],
                      introspection=introspection['clientId'], secret=client_secret, key_id=key['kid'],
                      certificate=key['x5c'][0], bearer=tokens['access_token'], refresh=tokens['refresh_token'],
                      other_bearer=other['access_token'])
        (root/'idp-fixture.json').write_text(json.dumps(config))
        print('PASS real Keycloak over trusted TLS, exact issuer and authorization code with S256', flush=True)
        yield claims, other_claims
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=20)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        print('Stopped temporary loopback Keycloak', flush=True)
