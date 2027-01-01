"""Report only the factor claim shape from a disposable Keycloak code exchange."""
import base64
import hashlib
import hmac
from http.cookiejar import CookieJar
import json
import re
import secrets
import ssl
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
client = 'oa-pm01-human'

class Form(HTMLParser):
    def __init__(self, markup):
        super().__init__()
        self.action = None
        self.feed(markup)
    def handle_starttag(self, tag, attrs):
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
verifier=b64(secrets.token_bytes(48))
state=secrets.token_hex(16)
auth=url.urlencode(dict(client_id=client,redirect_uri=callback,response_type='code',scope='openid',state=state,
            code_challenge_method='S256',code_challenge=b64(hashlib.sha256(verifier.encode()).digest())))
def post(address, data):
    assert address and address.startswith(issuer+'/')
    return opener.open(address, url.urlencode(data).encode(), timeout=8)

with opener.open(endpoint+'auth?'+auth, timeout=8) as response:
    action=Form(response.read().decode()).action
with post(action,dict(username='pm01-strong',password=cfg['password'])) as response:
    action=Form(response.read().decode()).action
try:
    with post(action,dict(otp=otp())):
        raise RuntimeError('OTP did not yield code')
except urllib.error.HTTPError as error:
    assert error.code in (302,303)
    landing=url.urlsplit(error.headers['Location'])
    assert landing._replace(query='',fragment='').geturl()==callback
    returned=url.parse_qs(landing.query)
assert returned['state']==[state]
with post(endpoint+'token',dict(grant_type='authorization_code',client_id=client,code=returned['code'][0],
        redirect_uri=callback,code_verifier=verifier)) as response:
    access=json.load(response)['access_token']
claim=json.loads(base64.urlsafe_b64decode(access.split('.')[1]+'==='))
acr=claim.get('acr')
amr=claim.get('amr')
age=claim.get('auth_time')
print(json.dumps({
    'acr':acr if acr in ('0','1','2') else type(acr).__name__,
    'methods':sorted(amr) if isinstance(amr,list) and all(a in ('pwd','otp') for a in amr) else type(amr).__name__,
    'auth_time_type':type(age).__name__,
    'auth_time_within_two_minutes':type(age) is int and 0 <= int(time.time())-age < 120,
}))
