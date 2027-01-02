"""One native Keycloak forgot-password submission in a dedicated synthetic realm.

No CLI or side effects on import. Does not follow the emailed link or exchange
codes. Its caller owns approved network boundaries and fixture lifecycle.
"""
from base64 import urlsafe_b64encode
from hashlib import sha256
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from pathlib import Path
import re
from secrets import token_urlsafe
import ssl
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import (HTTPRedirectHandler, HTTPCookieProcessor, HTTPSHandler,
                            ProxyHandler, build_opener)

from capture import mailbox
from recovery_link import provider_for

MAX_HTML = 256 * 1024
CLIENT = 'oa-pm01-human'
CALLBACK = 'https://localhost:3443/oidc/pm01/callback'
GENERIC_CONFIRMATION = 'You should receive an email shortly with further instructions.'


class NativeRequestError(RuntimeError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class ResetPage(HTMLParser):
    def __init__(self, markup):
        super().__init__()
        self.links = []
        self.forms = []
        self.inputs = set()
        self.text = []
        self.feed(markup)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag not in ('a', 'form', 'input'):
            return
        values = dict(attrs)
        if len(values) != len(attrs):
            return
        if tag == 'input':
            self.inputs.add(values.get('name'))
        elif tag == 'a':
            self.links.append(values.get('href'))
        elif (values.get('method') or '').lower() == 'post':
            self.forms.append(values.get('action'))


    def handle_data(self, data):
        self.text.append(data)


def synthetic_login(value):
    if isinstance(value, str) and re.fullmatch(r'pm01-[a-z0-9-]{1,50}', value):
        return True
    try:
        mailbox(value)
        return True
    except ValueError:
        return False


def reset_url(value, issuer):
    if (not isinstance(value, str) or not 0 < len(value) <= 8192
            or any(ord(c) < 33 or ord(c) > 126 or c == '\\' for c in value)):
        return None
    base = provider_for(issuer)
    target = urlsplit(urljoin(issuer + '/', value))
    if ((target.scheme, target.netloc, target.path) ==
            (base.scheme, base.netloc, base.path + '/login-actions/reset-credentials')
            and not target.fragment and target.query):
        return target.geturl()
    return None


def only_reset_target(values, issuer):
    targets = [target for value in values if (target := reset_url(value, issuer))]
    if len(targets) != 1:
        raise ValueError
    return targets[0]


def submit_native_once(issuer, ca_path, username, *, require_generic_confirmation=False,
                       before_submit=None, request_timeout=4):
    """Return True only for an expected HTTP envelope; not proof of mail delivery."""
    try:
        provider_for(issuer)
        if (not synthetic_login(username) or not Path(ca_path).is_absolute()
                or type(request_timeout) is not int or not 1 <= request_timeout <= 15):
            raise ValueError
        tls = ssl.create_default_context(cafile=ca_path)
        if not tls.check_hostname or tls.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError
        cookies = CookieJar()
        client = build_opener(ProxyHandler({}), HTTPSHandler(context=tls), NoRedirect(), HTTPCookieProcessor(cookies))
        verifier = token_urlsafe(48)
        challenge = urlsafe_b64encode(sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')
        auth = issuer + '/protocol/openid-connect/auth?' + urlencode({
            'client_id': CLIENT, 'redirect_uri': CALLBACK, 'response_type': 'code', 'scope': 'openid',
            'state': token_urlsafe(24), 'nonce': token_urlsafe(24), 'code_challenge_method': 'S256',
            'code_challenge': challenge,
        })

        def html(url, data=None):
            with client.open(url, data, timeout=request_timeout) as response:
                if response.status != 200 or response.headers.get_content_type() != 'text/html':
                    raise ValueError
                body = response.read(MAX_HTML + 1)
                if len(body) > MAX_HTML:
                    raise ValueError
                return body.decode('utf-8')

        login = ResetPage(html(auth))
        reset = ResetPage(html(only_reset_target(login.links, issuer)))
        target = only_reset_target(reset.forms, issuer)
        if before_submit is not None:
            before_submit()
        confirmation = html(target, urlencode({'username': username}).encode('ascii'))
        if require_generic_confirmation:
            page = ResetPage(confirmation)
            if page.text.count(GENERIC_CONFIRMATION) != 1:
                raise ValueError
        return True
    except Exception:
        raise NativeRequestError('native recovery request did not return the expected synthetic flow') from None
