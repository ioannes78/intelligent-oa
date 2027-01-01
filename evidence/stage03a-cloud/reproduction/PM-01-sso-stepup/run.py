"""Disposable Stage 03-A loopback identity trial."""
import base64
import glob
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time

os.umask(0o077)
trial = Path(__file__).resolve().parent
inputs = Path('/workspace/stage03a-inputs')
source = Path('/workspace/stage03a-integration')
java_home = inputs / 'build-tools/amazon-corretto-21.0.13.1.2-linux-x64'
postgres = inputs / 'postgres17'
pg = postgres / 'usr/lib/postgresql/17/bin'
keycloak = inputs / 'keycloak/keycloak-26.8.4'
jar = inputs / 'offline-run-stage03a-parallel/oa-server/oa-bootstrap/target/oa-bootstrap-0.0.0-SNAPSHOT.jar'
oa = 'https://localhost:3443'
idp = 'https://127.0.0.1:3543'
issuer = idp + '/realms/pm01-synthetic'
user_id = '53d8223a-8842-4235-a0cc-9f91da2dea51'
weak_id = '2b29dbb4-997d-4f70-a3ca-241b2cb826ac'
root = Path(tempfile.mkdtemp(prefix='stage03a-oidc-', dir=trial))
children = []
stage = 'preflight'

def run(args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, cwd=root,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs).stdout

def start(name, args, env):
    log = (root / (name + '.log')).open('wb')
    with log:
        child = subprocess.Popen([str(arg) for arg in args], cwd=root, env=env,
                                 stdout=log, stderr=subprocess.STDOUT)
    children.append((name, child))
    return child

def ready(child, url):
    for _ in range(180):
        if child.poll() is not None:
            raise RuntimeError('closed while waiting for HTTPS readiness')
        try:
            return run(['curl', '--noproxy', '*', '--silent', '--show-error', '--fail',
                        '--max-time', '2', '--cacert', root / 'ca.crt', url])
        except subprocess.CalledProcessError:
            time.sleep(1)
    raise RuntimeError('HTTPS readiness timeout')

def cert(name, san):
    run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
         '-subj', '/CN=Stage 03-A temporary leaf', '-keyout', name+'.key', '-out', name+'.csr'])
    (root/(name+'.ext')).write_text(f'subjectAltName={san}\nextendedKeyUsage=serverAuth\n')
    run(['openssl', 'x509', '-req', '-in', name+'.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key',
         '-CAcreateserial', '-days', '1', '-extfile', name+'.ext', '-out', name+'.crt'])

def properties(items):
    return ''.join(f'{key}={value}\n' for key,value in items.items())

try:
    for port in (3543,):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', port))
    stage = 'temporary TLS and realm'
    run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Stage 03-A temporary CA',
         '-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign',
         '-keyout','ca.key','-out','ca.crt'])
    cert('keycloak','IP:127.0.0.1')
    oidc_secret, user_password = [secrets.token_hex(24) for _ in range(2)]

    candidate = json.loads((source/'infra/config/pm01-keycloak-candidate.json').read_text())
    public, internal = candidate['humanClient'], candidate['introspectionClient']
    public.update(enabled=True, redirectUris=[oa+'/oidc/pm01/callback'], webOrigins=[oa])
    public['attributes']['post.logout.redirect.uris'] = oa+'/oidc/pm01/signed-out'
    internal.update(enabled=True, secret=oidc_secret)
    public['protocolMappers'] += [
        dict(name='fixture-acr', protocol='openid-connect', protocolMapper='oidc-acr-mapper',
             config={'access.token.claim':'true','id.token.claim':'false'}),
        dict(name='fixture-amr', protocol='openid-connect', protocolMapper='oidc-amr-mapper',
             config={'access.token.claim':'true','id.token.claim':'false'}),
        dict(name='fixture-auth-time', protocol='openid-connect', protocolMapper='oidc-usersessionmodel-note-mapper',
             config={'user.session.note':'AUTH_TIME','claim.name':'auth_time','jsonType.label':'long',
                     'access.token.claim':'true','id.token.claim':'false'}),
    ]
    otp_secret = secrets.token_hex(10)
    def execution(provider, priority, requirement='REQUIRED', config=None):
        result = dict(authenticator=provider, requirement=requirement, priority=priority,
                      authenticatorFlow=False, userSetupAllowed=False)
        if config:
            result['authenticatorConfig'] = config
        return result

    def user(uid, name, credentials):
        return dict(id=uid, username=name, enabled=True, firstName='Synthetic', lastName='Tester',
                    email=name+'@example.invalid', emailVerified=True, credentials=credentials)
    password = dict(type='password', value=user_password, temporary=False)
    otp = dict(type='otp', userLabel='synthetic-otp',
               secretData=json.dumps({'value':otp_secret}),
               credentialData=json.dumps(dict(subType='totp', digits=6, counter=0, period=30, algorithm='HmacSHA1')))
    def step(alias, priority, requirement='CONDITIONAL'):
        return dict(flowAlias=alias, requirement=requirement, priority=priority,
                    authenticatorFlow=True, userSetupAllowed=False)
    def flow(alias, executions, top_level=False):
        return dict(alias=alias, providerId='basic-flow', topLevel=top_level,
                    builtIn=False, authenticationExecutions=executions)
    public['attributes']['default.acr.values'] = '1'
    realm = dict(realm='pm01-synthetic', enabled=True, sslRequired='all',
                 registrationAllowed=False, resetPasswordAllowed=False, clients=[public,internal],
                 browserFlow='fixture-sso-step-up', otpPolicyType='totp', otpPolicyAlgorithm='HmacSHA1',
                 otpPolicyDigits=6, otpPolicyPeriod=30, otpPolicyLookAheadWindow=1,
                 attributes={'acr.loa.map':json.dumps({'1':1,'2':2})},
                 authenticationFlows=[
                     flow('fixture-sso-step-up',[execution('auth-cookie',10,'ALTERNATIVE'),
                                               step('fixture-forms',20,'ALTERNATIVE')],True),
                     flow('fixture-forms',[step('fixture-level-one',10),step('fixture-level-two',20)]),
                     flow('fixture-level-one',[execution('conditional-level-of-authentication',10,config='fixture-loa1'),
                                               execution('auth-username-password-form',20,config='fixture-pwd')]),
                     flow('fixture-level-two',[execution('conditional-level-of-authentication',10,config='fixture-loa2'),
                                               execution('auth-otp-form',20,config='fixture-otp')]),
                 ],
                 authenticatorConfig=[
                     dict(alias='fixture-loa1',config={'loa-condition-level':'1','loa-max-age':'300'}),
                     dict(alias='fixture-loa2',config={'loa-condition-level':'2','loa-max-age':'120'}),
                     dict(alias='fixture-pwd', config={'default.reference.value':'pwd','default.reference.maxAge':'300'}),
                     dict(alias='fixture-otp', config={'default.reference.value':'otp','default.reference.maxAge':'120'}),
                 ],
                 users=[user(user_id,'pm01-strong',[password,otp])])
    kc = root/'keycloak'
    subprocess.run(['cp','-a',str(keycloak),str(kc)], check=True)
    (kc/'data/import').mkdir(parents=True, exist_ok=True)
    (kc/'data/import/pm01-synthetic-realm.json').write_text(json.dumps(realm))

    stage = 'Keycloak discovery and fixed signing key'
    kc_env={**os.environ,'JAVA_HOME':str(java_home)}
    identity=start('keycloak',[kc/'bin/kc.sh','start','--db=dev-mem','--cache=local','--import-realm',
                               '--http-enabled=false','--http-host=127.0.0.1','--https-port=3543',
                               '--hostname='+idp,'--https-certificate-file='+str(root/'keycloak.crt'),
                               '--https-certificate-key-file='+str(root/'keycloak.key')],kc_env)
    discovery=json.loads(ready(identity, issuer+'/.well-known/openid-configuration'))
    assert discovery['issuer']==issuer and 'S256' in discovery['code_challenge_methods_supported']
    assert discovery['jwks_uri']==issuer+'/protocol/openid-connect/certs'
    keys=json.loads(ready(identity,discovery['jwks_uri']))['keys']
    signing=next(k for k in keys if k.get('use')=='sig' and k.get('alg')=='RS256')
    pub = run(['openssl','x509','-inform','DER','-pubkey','-noout'],input=base64.b64decode(signing['x5c'][0]))
    spki=base64.b64encode(run(['openssl','pkey','-pubin','-outform','DER'],input=pub)).decode()
    print('Keycloak exact issuer, trusted TLS, S256 and pinned RS256 signing key read back',flush=True)

    stage = 'controlled SSO assurance exchange'
    settings=dict(oa=oa,idp=idp,root=str(root),password=user_password,otp=otp_secret,
                  secret=oidc_secret, client=public['clientId'], introspection=internal['clientId'],
                  public_key=pub.decode(), key_id=signing['kid'])
    (root/'settings.json').write_text(json.dumps(settings))
    subprocess.run([sys.executable,'-B',str(trial/'probe.py'),str(root/'settings.json')],
                   timeout=50, check=True)
except (RuntimeError, AssertionError, subprocess.SubprocessError, OSError, KeyError, StopIteration) as error:
    print('Trial stopped at:',stage, type(error).__name__, (str(error) if isinstance(error, RuntimeError) else ''),flush=True)
    if isinstance(error,subprocess.CalledProcessError):
        print('Subprocess exit code:',error.returncode,flush=True)
        err=(error.stderr or b'').decode(errors='replace') if isinstance(error.stderr,bytes) else ''
        for line in err.splitlines()[:6]:
            print(re.sub(r"[a-f0-9]{32,}",'<redacted>',line),flush=True)
    for name, child in children:
        if not (root/(name+'.log')).exists():
            continue
        lines=(root/(name+'.log')).read_text(errors='replace').splitlines()
        for line in [l for l in lines if re.search(r'ERROR|FATAL|Caused by:',l)][-7:]:
            print(name,re.sub(r"[A-Za-z0-9_-]{32,}(?:\.[A-Za-z0-9_-]+){0,2}",'<redacted>',line),flush=True)
    sys.exit(1)
finally:
    for name,child in reversed(children):
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        print('Stopped:',name,flush=True)
    import shutil
    shutil.rmtree(root)
