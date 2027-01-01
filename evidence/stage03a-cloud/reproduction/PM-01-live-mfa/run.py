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
    for port in (3443, 3543, 35432):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', port))
    assert (trial.parent/'oidc-trial/dist/index.html').is_file()
    stage = 'temporary TLS and realm'
    run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Stage 03-A temporary CA',
         '-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign',
         '-keyout','ca.key','-out','ca.crt'])
    cert('oa','DNS:localhost')
    cert('keycloak','IP:127.0.0.1')
    cert('db','IP:127.0.0.1')
    store_pass = secrets.token_hex(16)
    db_pass, oidc_secret, user_password = [secrets.token_hex(24) for _ in range(3)]
    run(['openssl','pkcs12','-export','-in','oa.crt','-inkey','oa.key','-certfile','ca.crt',
         '-name','oa','-out','oa.p12','-passout','stdin'], input=(store_pass+'\n').encode())
    run([java_home/'bin/keytool','-importcert','-noprompt','-alias','stage03a-ca','-file','ca.crt',
         '-keystore','trust.p12','-storepass',store_pass])
    home = root/'oa-home'
    (home/'.postgresql').mkdir(parents=True)
    (home/'.postgresql/root.crt').write_bytes((root/'ca.crt').read_bytes())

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
    step = dict(flowAlias='fixture-conditional-otp', requirement='CONDITIONAL', priority=20,
                authenticatorFlow=True, userSetupAllowed=False)
    realm = dict(realm='pm01-synthetic', enabled=True, sslRequired='all', loginWithEmailAllowed=False,
                 registrationAllowed=False, resetPasswordAllowed=False, clients=[public,internal],
                 browserFlow='fixture-mfa-browser', otpPolicyType='totp', otpPolicyAlgorithm='HmacSHA1',
                 otpPolicyDigits=6, otpPolicyPeriod=30, otpPolicyLookAheadWindow=1,
                 authenticationFlows=[
                     dict(alias='fixture-mfa-browser', providerId='basic-flow', topLevel=True, builtIn=False,
                          authenticationExecutions=[execution('auth-username-password-form',10,config='fixture-pwd'),step]),
                     dict(alias='fixture-conditional-otp', providerId='basic-flow', topLevel=False, builtIn=False,
                          authenticationExecutions=[execution('conditional-user-configured',10),
                                                    execution('auth-otp-form',20,config='fixture-otp')]),
                 ],
                 authenticatorConfig=[
                     dict(alias='fixture-pwd', config={'default.reference.value':'pwd','default.reference.maxAge':'180'}),
                     dict(alias='fixture-otp', config={'default.reference.value':'otp','default.reference.maxAge':'180'}),
                 ],
                 users=[user(user_id,'pm01-strong',[password,otp]),user(weak_id,'pm01-weak',[password])])
    kc = root/'keycloak'
    subprocess.run(['cp','-a',str(keycloak),str(kc)], check=True)
    (kc/'data/import').mkdir(parents=True, exist_ok=True)
    (kc/'data/import/pm01-synthetic-realm.json').write_text(json.dumps(realm))

    stage = 'PostgreSQL TLS roles and fixtures'
    db_env = {**os.environ, 'LD_LIBRARY_PATH': str(postgres/'usr/lib/x86_64-linux-gnu')}
    run([pg/'initdb','-D','pgdata','-U','trial_admin','-A','trust','--no-locale','-E','UTF8'], env=db_env)
    (root/'socket').mkdir()
    with (root/'pgdata/postgresql.conf').open('a') as fp:
        fp.write(f"\nlisten_addresses='127.0.0.1'\nport=35432\nunix_socket_directories='{root/'socket'}'\n"
                 f"ssl=on\nssl_cert_file='{root/'db.crt'}'\nssl_key_file='{root/'db.key'}'\n")
    (root/'pgdata/pg_hba.conf').write_text(
        'local all trial_admin trust\nlocal all oa_migrator trust\n'
        'hostssl stage03a oa_runtime 127.0.0.1/32 scram-sha-256\n')
    database = start('postgres', [pg/'postgres','-D',root/'pgdata'], db_env)
    psql = [pg/'psql','-X','-h',root/'socket','-p','35432','-v','ON_ERROR_STOP=1']
    for attempt in range(40):
        try:
            run([*psql,'-U','trial_admin','-d','postgres','-Atc','SELECT 1'],env=db_env)
            break
        except subprocess.CalledProcessError:
            if database.poll() is not None or attempt == 39:
                raise
            time.sleep(.25)
    setup = ("CREATE ROLE oa_migrator LOGIN;\n"
             f"CREATE ROLE oa_runtime LOGIN PASSWORD '{db_pass}';\n"
             "CREATE DATABASE stage03a OWNER oa_migrator;\n")
    run([*psql,'-U','trial_admin','-d','postgres'],input=setup.encode(),env=db_env)
    migration = [*psql,'-U','oa_migrator','-d','stage03a']
    for version in range(1,5):
        sql = next((source/'db/oa').glob(f'V{version:03d}__*.sql'))
        run([*migration,'-f', sql],env=db_env)
    for name in ['stage03a_identity.sql','stage03a_pm01_authority.sql']:
        sql=(source/'qa/fixtures'/name).read_text().replace('https://fixture.invalid/realms/syn-one', issuer)
        sql=sql.replace("'synthetic-one'", "'"+user_id+"'").replace("'synthetic-approver-one'", "'"+weak_id+"'")
        run(migration,input=sql.encode(),env=db_env)
    print('PostgreSQL 17 TLS, distinct migration/runtime roles, V001–V004 and synthetic fixtures ready',flush=True)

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

    stage = 'OA HTTPS and browser entry'
    conf = {
        'server.address':'127.0.0.1','server.port':'3443','server.ssl.enabled':'true',
        'server.ssl.key-store':str(root/'oa.p12'),'server.ssl.key-store-password':store_pass,
        'server.ssl.key-store-type':'PKCS12','server.forward-headers-strategy':'none',
        'server.servlet.session.tracking-modes':'cookie','server.servlet.session.cookie.http-only':'true',
        'server.servlet.session.cookie.secure':'true','server.servlet.session.cookie.same-site':'lax',
        'server.servlet.session.cookie.path':'/','server.servlet.session.cookie.name':'__Host-OA_PM01',
        'server.tomcat.accesslog.enabled':'false','spring.mvc.log-request-details':'false',
        'spring.web.resources.static-locations': (trial.parent/'oidc-trial/dist').as_uri()+'/',
        'oa.pm01.enabled':'true','oa.pm01.issuer':issuer,'oa.pm01.web.enabled':'true',
        'oa.pm01.web.origin':oa,'oa.pm01.web.session-ttl-seconds':'30' if '--expiry-batch' in sys.argv else '180',
        'oa.pm01.web.profile-mfa.enabled':'true',
        'oa.pm01.web.profile-mfa.trusted-acrs':'1',
        'oa.pm01.web.profile-mfa.method-families':'pwd=knowledge,otp=possession',
        'oa.pm01.web.profile-mfa.required-families':'knowledge,possession',
        'oa.pm01.web.profile-mfa.max-authentication-age-seconds':'120',
        'oa.pm01.web.profile-mfa.max-introspection-age-seconds':'10',
        'oa.pm01.human-client-id':public['clientId'],'oa.pm01.introspection-client-id':internal['clientId'],
        'oa.pm01.introspection-client-secret':oidc_secret,'oa.pm01.audience':candidate['oaPm01']['audience'],
        'oa.pm01.signature.key-id':signing['kid'],'oa.pm01.signature.public-key-spki':spki,
        'oa.pm01.tenant-id':'11111111-0000-4000-8000-000000000001',
        'oa.pm01.db.host':'127.0.0.1','oa.pm01.db.port':'35432','oa.pm01.db.name':'stage03a',
        'oa.pm01.db.password':db_pass,
    }
    (root/'application.properties').write_text(properties(conf))
    java=java_home/'bin/java'
    args_file=root/'java.args'
    args_file.write_text(f'-Duser.home={home}\n-Djavax.net.ssl.trustStore={root}/trust.p12\n-Djavax.net.ssl.trustStorePassword={store_pass}\n')
    app=start('oa',[java,'@'+str(args_file),'-jar',jar,'--spring.config.location=file:' + str(root/'application.properties')],os.environ)
    html=ready(app,oa+'/')
    assert b'<div id="app">' in html
    settings=dict(oa=oa,idp=idp,root=str(root),password=user_password,otp=otp_secret)
    (root/'browser-settings.json').write_text(json.dumps(settings))
    stage = 'Playwright browser trial'
    if '--prepare-only' in sys.argv:
        print('Ready for approved browser command:', root/'browser-settings.json', flush=True)
        deadline = time.monotonic() + 330
        while not (root/'finish').exists() and time.monotonic() < deadline:
            time.sleep(.5)
        if not (root/'finish').exists():
            raise RuntimeError('browser execution timing window expired')
    else:
        entry = 'provider-browser.cjs' if '--logout-batch' in sys.argv else 'browser.cjs'
        command = ['node',str(trial/entry),str(root/'browser-settings.json')]
        if '--late-oa-only' in sys.argv:
            command.append('lateOACallback')
        if '--expiry-batch' in sys.argv:
            command.append('expiry')
        completed=subprocess.run(command,timeout=110)
        if completed.returncode:
            raise RuntimeError('browser assertions failed')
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
