"""Run official Keycloak with disposable PostgreSQL, OIDC code+PKCE and Spring Security.
Only synthetic data, loopback and random ephemeral secrets."""
import os, pathlib, pwd, secrets, socket, subprocess, tempfile, time, json, shutil, base64, hashlib, urllib.request as ur, urllib.parse as up, urllib.error as ue, http.cookiejar, html.parser
root=pathlib.Path(__file__).resolve().parents[3]
tools=root.parent/'oa-stage02c-tools'
lab=tools/'keycloak-lab'
pg=tools/'postgresql-lab/install'
bin=pg/'usr/lib/postgresql/17/bin'
env=os.environ.copy(); env['LD_LIBRARY_PATH']=str(pg/'usr/lib/x86_64-linux-gnu')
env['JAVA_HOME']=str(tools/'install/amazon-corretto-21.0.13.1.2-linux-x64')
def port():
    with socket.socket() as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
def run(a, **kw): return subprocess.run([str(x) for x in a],env=env,check=True,**kw)
def write(path,data): path.write_text(data);path.chmod(0o600)
def b64(data): return base64.urlsafe_b64encode(data).rstrip(b'=').decode()
def claim(token): return json.loads(base64.urlsafe_b64decode(token.split('.')[1]+'===')) # identity mapping fixture only; Spring validates the JWT.
class NoCallback(ur.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if up.urlsplit(newurl)._replace(query='',fragment='').geturl()==callback: return None
        if not newurl.startswith(issuer+'/'): raise RuntimeError('unexpected redirect origin')
        return super().redirect_request(req,fp,code,msg,headers,newurl)
class LoginForm(html.parser.HTMLParser):
    def __init__(self): super().__init__();self.action=None
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=='form' and a.get('id')=='kc-form-login': self.action=a.get('action')
def request(opener,url,data=None):
    if not url.startswith(issuer+'/'): raise RuntimeError('non-lab URL')
    return opener.open(url, None if data is None else up.urlencode(data).encode(),timeout=20)
def token_code(username,password):
    # Loopback-only browser-style secure-cookie handling; no public HTTP or production use.
    opener=ur.build_opener(ur.ProxyHandler({}),ur.HTTPCookieProcessor(http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(secure_protocols=('https','wss','http')))),NoCallback())
    verifier=b64(secrets.token_bytes(48)); state=secrets.token_hex(16)
    q=up.urlencode(dict(client_id='oa-web',redirect_uri=callback,response_type='code',scope='openid',state=state,code_challenge=b64(hashlib.sha256(verifier.encode()).digest()),code_challenge_method='S256'))
    with request(opener,issuer+'/protocol/openid-connect/auth?'+q) as r:
        parser=LoginForm();parser.feed(r.read().decode());login=up.urljoin(r.url,parser.action or '')
    if not parser.action: raise RuntimeError('login form missing')
    try:
        with request(opener,login,dict(username=username,password=password,credentialId='')) as r: raise RuntimeError('login did not redirect to callback: '+str(r.status))
    except ue.HTTPError as exc:
        if exc.code not in (302,303) or not exc.headers.get('Location','').startswith(callback): raise
        q=up.parse_qs(up.urlsplit(exc.headers['Location']).query)
    assert q['state']==[state] and 'code' in q
    with request(opener,issuer+'/protocol/openid-connect/token',dict(grant_type='authorization_code',client_id='oa-web',redirect_uri=callback,code=q['code'][0],code_verifier=verifier)) as r: return json.load(r)['access_token']
def service_token(client,secret):
    with request(ur.build_opener(ur.ProxyHandler({})),issuer+'/protocol/openid-connect/token',dict(grant_type='client_credentials',client_id=client,client_secret=secret)) as r: return json.load(r)['access_token']
def mapper(audience="oa-api"):
    return dict(name='oa-api-audience',protocol='openid-connect',protocolMapper='oidc-audience-mapper',config={'included.custom.audience':audience,'access.token.claim':'true','id.token.claim':'false'})
with tempfile.TemporaryDirectory(prefix='oidc-',dir=lab) as tmp:
    tmp=pathlib.Path(tmp); data=tmp/'pg'; kc=tmp/'kc'; shutil.copytree(lab/'install/keycloak-26.8.4',kc)
    admin=secrets.token_hex(24); dbpw=secrets.token_hex(24); pwfile=tmp/'pw';write(pwfile,admin+'\n')
    pgport=port();kcport=port(); callback=f'http://127.0.0.1:{port()}/callback'; host=f'http://127.0.0.1:{kcport}'; issuer=host+'/realms/oa-lab'
    passwords={n:secrets.token_hex(24) for n in ('a','b','agent','wrong','missing')}
    clients=[dict(clientId='oa-web',enabled=True,publicClient=True,standardFlowEnabled=True,directAccessGrantsEnabled=False,redirectUris=[callback],attributes={'pkce.code.challenge.method':'S256'},protocol='openid-connect',protocolMappers=[mapper()])]
    users=[dict(username=n,enabled=True,emailVerified=True,firstName='Synthetic',lastName=n,email=f'{n}@example.invalid',credentials=[dict(type='password',value=passwords[n],temporary=False)],realmRoles=['human-approver']) for n in ('a','b')]
    for n in ('agent','wrong','missing'):
        client='oa-'+n
        clients.append(dict(clientId=client,enabled=True,publicClient=False,secret=passwords[n],serviceAccountsEnabled=True,standardFlowEnabled=False,directAccessGrantsEnabled=False,protocol='openid-connect',protocolMappers=[mapper()] if n=='agent' else [mapper('other-api')] if n=='wrong' else []))
        users.append(dict(username='service-account-'+client,enabled=True,serviceAccountClientId=client,realmRoles=['agent-draft'] if n=='agent' else []))
    realm=dict(realm='oa-lab',enabled=True,sslRequired='none',accessTokenLifespan=300,registrationAllowed=False,roles={'realm':[dict(name='human-approver'),dict(name='agent-draft')]},clients=clients,users=users)
    imp=kc/'data/import';imp.mkdir(parents=True);write(imp/'oa-lab-realm.json',json.dumps(realm))
    proc=None
    try:
        run([bin/'initdb','-D',data,'-L',pg/'usr/share/postgresql/17','--auth-local=scram-sha-256','--pwfile='+str(pwfile),'--auth-host=scram-sha-256','--username='+pwd.getpwuid(os.getuid()).pw_name,'--locale=C.UTF-8','--encoding=UTF8'],stdout=subprocess.DEVNULL)
        run([bin/'pg_ctl','-D',data,'-l',lab/'evidence/pg.log','-o',f"-h 127.0.0.1 -p {pgport} -c unix_socket_directories='' -c jit=off -c max_connections=30 -c shared_buffers=32MB",'-w','start'])
        env['PGPASSWORD']=admin; pwfile.unlink()
        run([bin/'psql','-h','127.0.0.1','-p',pgport,'-d','postgres','-X','-v','ON_ERROR_STOP=1'],input=f"CREATE ROLE kc_lab LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{dbpw}';\nCREATE DATABASE kc_lab OWNER kc_lab;\n",text=True)
        env.pop('PGPASSWORD')
        kcenv=env|{'KC_DB_USERNAME':'kc_lab','KC_DB_PASSWORD':dbpw,'KC_BOOTSTRAP_ADMIN_USERNAME':'labadmin','KC_BOOTSTRAP_ADMIN_PASSWORD':secrets.token_hex(24),'JAVA_OPTS_KC_HEAP':'-Xms128m -Xmx768m'}
        with (lab/'evidence/keycloak.log').open('w') as log:
            proc=subprocess.Popen([str(kc/'bin/kc.sh'),'start-dev','--http-host=127.0.0.1',f'--http-port={kcport}',f'--hostname={host}','--cache=local','--db=postgres',f'--db-url=jdbc:postgresql://127.0.0.1:{pgport}/kc_lab','--db-pool-max-size=10','--import-realm'],env=kcenv,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            opener=ur.build_opener(ur.ProxyHandler({}))
            for i in range(240):
                if proc.poll() is not None: raise RuntimeError('Keycloak exited; see keycloak.log')
                try:
                    with request(opener,issuer+'/.well-known/openid-configuration') as r: assert json.load(r)['issuer']==issuer
                    break
                except (OSError,ue.URLError): time.sleep(1)
            else: raise RuntimeError('Keycloak startup timeout')
            print('DISCOVERY and real PostgreSQL Keycloak: PASS',flush=True)
            tokens={n:token_code(n,passwords[n]) for n in ('a','b')}
            print('Authorization code + S256 PKCE, two synthetic users: PASS',flush=True)
            tokens.update({n:service_token('oa-'+n,passwords[n]) for n in ('agent','wrong','missing')})
            assert 'other-api' in claim(tokens['wrong']).get('aud',[]) and 'oa-api' not in claim(tokens['wrong']).get('aud',[])
            assert not claim(tokens['missing']).get('aud')
            print('Client credentials, three independent service clients: PASS',flush=True)
            tokdir=tmp/'tokens';tokdir.mkdir(mode=0o700)
            for n,t in tokens.items(): write(tokdir/n,t)
            env.update(OA_OIDC_ISSUER=issuer,OA_TOKEN_DIR=str(tokdir),OA_TENANT_A_SUB=claim(tokens['a'])['sub'],OA_TENANT_B_SUB=claim(tokens['b'])['sub'],OA_AGENT_SUB=claim(tokens['agent'])['sub'])
            if os.environ.get('OA_STAGE02C_PIPELINE_ONLY')!='1':
                run(['bash',root/'scripts/dev/with-stage02c-maven.sh','-f',root/'qa/integration/keycloak-probe/pom.xml','test'],cwd=root,timeout=360)
            if os.environ.get('OA_STAGE02C_INTEGRATED')=='1':
                run(['python',root/'qa/integration/seaweedfs-probe/run.py'],cwd=root,timeout=600)
    finally:
        if proc is not None and proc.poll() is None:
            import signal
            os.killpg(proc.pid,signal.SIGTERM)
            try: proc.wait(timeout=25)
            except subprocess.TimeoutExpired: os.killpg(proc.pid,signal.SIGKILL);proc.wait()
        if (data/'postmaster.pid').exists(): run([bin/'pg_ctl','-D',data,'-m','fast','-w','stop'])
