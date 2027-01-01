"""Report only the factor claim shape from a disposable Keycloak code exchange."""
import base64
import hashlib
import hmac
from http.cookiejar import CookieJar
import json
import secrets
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse as url
import urllib.request as http
from html.parser import HTMLParser
from pathlib import Path

settings = Path(sys.argv[1]).resolve()
cfg = json.loads(settings.read_text())
issuer = cfg['idp'] + '/realms/pm01-synthetic'
endpoint = issuer + '/protocol/openid-connect/'
callback = cfg['oa'] + '/oidc/pm01/callback'
client = cfg['client']

class Form(HTMLParser):
    def __init__(self, markup):
        super().__init__()
        self.action = None
        self.inputs = set()
        self.feed(markup)
    def handle_starttag(self, tag, attrs):
        if tag == 'input':
            self.inputs.add(dict(attrs).get('name'))
        if tag == 'form':
            action = dict(attrs).get('action', '')
            if action.startswith(issuer + '/login-actions/'):
                self.action = action

class Redirect(http.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if url.urlsplit(newurl)._replace(query='',fragment='').geturl()==callback:
            return None
        if not newurl.startswith(issuer+'/'):
            raise RuntimeError('Unexpected auth origin')
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

def otp():
    digest=hmac.digest(cfg['otp'].encode(), (int(time.time()) // 30).to_bytes(8,'big'), 'sha1')
    offset=digest[-1]&15
    return f'{(int.from_bytes(digest[offset:offset+4],"big")&0x7fffffff)%1000000:06d}'

jar=CookieJar()
opener=http.build_opener(http.ProxyHandler({}), http.HTTPSHandler(context=ssl.create_default_context(cafile=settings.parent/'ca.crt')),
                         http.HTTPCookieProcessor(jar),Redirect())
def exchange(level, answers, silent=False, silent_denied=True):
    verifier=b64(secrets.token_bytes(48))
    state=secrets.token_hex(16)
    query=dict(client_id=client,redirect_uri=callback,response_type='code',scope='openid',state=state,
               acr_values=level,claims=json.dumps({'id_token':{'acr':{'essential':True,'values':[level]}}}),
               code_challenge_method='S256',code_challenge=b64(hashlib.sha256(verifier.encode()).digest()))
    if silent:
        query['prompt']='none'
    forms = []
    try:
        response=opener.open(endpoint+'auth?'+url.urlencode(query),timeout=8)
        for name, data in answers:
            with response:
                form=Form(response.read().decode())
            if not form.action or name not in form.inputs:
                raise RuntimeError('Expected '+name+' factor challenge; form inputs classified as '
                                   +str(sorted(n for n in form.inputs if n in ('username','password','otp'))))
            forms.append(name)
            response=opener.open(form.action,url.urlencode(data).encode(),timeout=8)
        with response:
            raise RuntimeError('Expected provider redirect after '+str(forms))
    except urllib.error.HTTPError as error:
        if error.code not in (302,303):
            raise RuntimeError('Provider did not return an OIDC callback') from None
        landing=url.urlsplit(error.headers['Location'])
        assert landing._replace(query='',fragment='').geturl()==callback
        returned=url.parse_qs(landing.query)
    assert returned['state']==[state]
    if silent and silent_denied:
        assert not forms and 'code' not in returned and returned.get('error') in (['login_required'],['interaction_required'])
        return None
    assert len(forms)==len(answers) and 'code' in returned
    request=url.urlencode(dict(grant_type='authorization_code',client_id=client,code=returned['code'][0],
                    redirect_uri=callback,code_verifier=verifier)).encode()
    with opener.open(endpoint+'token',request,timeout=8) as response:
        token=json.load(response)['access_token']
    return token

def verified_claims(token):
    header, claims, signature=token.split('.')
    def decode(text):
        return base64.urlsafe_b64decode(text+'===')
    header_claims=json.loads(decode(header))
    assert header_claims['alg']=='RS256' and header_claims['kid']==cfg['key_id']
    signature_file=settings.parent/'signature.bin'
    public_file=settings.parent/'public.pem'
    signature_file.write_bytes(decode(signature))
    public_file.write_text(cfg['public_key'])
    subprocess.run(['openssl','dgst','-sha256','-verify',str(public_file),'-signature',str(signature_file)],
                   input=(header+'.'+claims).encode(),capture_output=True,check=True,timeout=5)
    authorization=base64.b64encode((cfg['introspection']+':'+cfg['secret']).encode()).decode()
    req=http.Request(endpoint+'token/introspect',url.urlencode({'token':token,'token_type_hint':'access_token'}).encode(),
                    headers={'Authorization':'Basic '+authorization})
    with opener.open(req,timeout=8) as response:
        live=json.load(response)
    data=json.loads(decode(claims))
    assert live['active'] and all(live[k]==data[k] for k in ('iss','sub','exp','sid')) and data['iss']==issuer
    return data

password = ('password',dict(username='pm01-strong',password=cfg['password']))
low = verified_claims(exchange('1',[password]))
assert low['acr']=='1' and set(low['amr'])=={'pwd'} and type(low['auth_time']) is int
print('PASS initial real password-only ACR 1',flush=True)
assert exchange('2',[],silent=True) is None
print('PASS existing low SSO cannot silently obtain required ACR 2',flush=True)
time.sleep(2)
high = verified_claims(exchange('2',[('otp',dict(otp=otp()))]))
assert high['acr']=='2' and set(high['amr'])=={'pwd','otp'} and type(high['auth_time']) is int
assert low['sid']==high['sid'] and low['sub']==high['sub']
print('PASS existing SSO uses additional OTP and keeps the same session',flush=True)
assert high['auth_time']>=low['auth_time']
print(json.dumps({'auth_time_advanced':high['auth_time']>low['auth_time'],
                  'auth_time_delta_seconds':high['auth_time']-low['auth_time'],
                  'signed_and_live_verified':True}),flush=True)
time.sleep(2)
reused = verified_claims(exchange('2', [], silent=True, silent_denied=False))
assert reused['sid']==high['sid'] and reused['acr']=='2' and set(reused['amr'])=={'pwd','otp'}
assert reused['auth_time']==high['auth_time']
print('PASS silent reuse after OTP retains the factor event timestamp',flush=True)
