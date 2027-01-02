"""Native synthetic reset and IdP online-session controls. Links and tokens stay in memory."""
from base64 import urlsafe_b64encode
from hashlib import sha256
import hmac
from http.cookiejar import CookieJar
import json
from secrets import token_urlsafe
import ssl
from threading import Thread
from time import monotonic, sleep, time
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
from urllib.request import build_opener, HTTPSHandler, HTTPCookieProcessor, ProxyHandler, Request

from capture import Inbox, LoopbackCapture
from native_request import CALLBACK, CLIENT, MAX_HTML, NoRedirect, ResetPage, submit_native_once
from realm_fixture import REALM
from recovery_link import provider_for, recover_url


def form_action(page, issuer, operation):
    expected = issuer + '/login-actions/' + operation
    matches = [action for action in page.forms if action and action.startswith(expected + '?')
               and not urlsplit(action).fragment]
    if len(matches) != 1:
        raise RuntimeError('unexpected native form')
    return matches[0]


def page(response):
    with response:
        if response.headers.get_content_type() != 'text/html':
            raise RuntimeError('unexpected native response')
        content = response.read(MAX_HTML + 1)
        if len(content) > MAX_HTML:
            raise RuntimeError('native response too large')
        return ResetPage(content.decode('utf-8'))


def otp_code(secret):
    digest = hmac.digest(secret.encode('ascii'), (int(time()) // 30).to_bytes(8, 'big'), 'sha1')
    offset = digest[-1] & 15
    return f'{(int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff) % 1000000:06d}'


def capture_reset_link(*, issuer, smtp_port, smtp_cert, smtp_key, idp_ca, sender, recipient, username):
    capture_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    capture_tls.minimum_version = ssl.TLSVersion.TLSv1_2
    capture_tls.load_cert_chain(smtp_cert, smtp_key)
    inbox = Inbox(sender, (recipient,))
    with LoopbackCapture(smtp_port, capture_tls, inbox) as server:
        worker = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05})
        worker.start()
        try:
            submit_native_once(issuer, idp_ca, username, require_generic_confirmation=True, request_timeout=12)
            message = inbox.take(recipient)
            if message is None:
                raise RuntimeError('expected reset email')
            return recover_url(message, issuer)
        finally:
            server.shutdown()
            worker.join()

def run_expired_link_slice(*, issuer, smtp_port, smtp_cert, smtp_key, idp_ca, sender, recipient,
                           username, run_approved=False, progress=lambda stage: None):
    base = provider_for(issuer)
    if run_approved is not True or base.path != f'/realms/{REALM}' or base.port == smtp_port:
        raise ValueError('approved isolated recovery fixture required')
    link = capture_reset_link(issuer=issuer, smtp_port=smtp_port, smtp_cert=smtp_cert, smtp_key=smtp_key,
                              idp_ca=idp_ca, sender=sender, recipient=recipient, username=username)
    progress('waiting for the unused native recovery link to age past 300 seconds')
    expires = monotonic() + 302
    while (remaining := expires - monotonic()) > 0:
        sleep(min(remaining, 30))

    http = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=idp_ca)),
                        HTTPCookieProcessor(CookieJar()), NoRedirect())
    try:
        expired = page(http.open(link, timeout=12))
    except HTTPError as error:
        if error.code != 400:
            error.close()
            raise RuntimeError(f'unexpected expired link HTTP {error.code}') from None
        expired = page(error)
    texts = {' '.join(text.split()) for text in expired.text}
    if 'password-new' in expired.inputs or not texts.intersection({
        'Action expired.', 'Action expired. Please start again.', 'Action expired. Please continue with login now.'
    }):
        raise RuntimeError('provider did not show the native expiry response')
    return {'link':'UNUSED-NATURAL-EXPIRY', 'age_seconds_at_least':302,
            'provider_expiry_message':True, 'reset_form':False}


def run_reset_slice(*, issuer, smtp_port, smtp_cert, smtp_key, idp_ca, sender, recipient, username,
                    password, other_user, other_password, otp, run_approved=False, progress=lambda stage: None):
    base = provider_for(issuer)
    if run_approved is not True or base.path != f'/realms/{REALM}' or base.port == smtp_port:
        raise ValueError('approved isolated recovery fixture required')

    def client():
        return build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=idp_ca)),
                            HTTPCookieProcessor(CookieJar()), NoRedirect())

    endpoint = issuer + '/protocol/openid-connect/'

    last_otp_step = None

    def exchange(login, secret, *, second_factor=None, rejected=False):
        nonlocal last_otp_step
        http = client()
        verifier = token_urlsafe(48)
        state = token_urlsafe(24)
        challenge = urlsafe_b64encode(sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')
        query = urlencode(dict(client_id=CLIENT, redirect_uri=CALLBACK, scope='openid',
                               response_type='code', state=state, code_challenge_method='S256', code_challenge=challenge))
        landing = page(http.open(endpoint + 'auth?' + query, timeout=12))
        try:
            after_password = page(http.open(form_action(landing, issuer, 'authenticate'),
                                           urlencode(dict(username=login, password=secret)).encode(), timeout=12))
            if rejected:
                if 'password' not in after_password.inputs or 'otp' in after_password.inputs:
                    raise RuntimeError('old password did not return a password challenge')
                return
            if not second_factor or 'otp' not in after_password.inputs:
                raise RuntimeError('expected OTP challenge')
            now = time()
            if last_otp_step == int(now) // 30:
                sleep((last_otp_step + 1) * 30 - now + 0.2)
            last_otp_step = int(time()) // 30
            page(http.open(form_action(after_password, issuer, 'authenticate'),
                           urlencode({'otp': otp_code(second_factor)}).encode(), timeout=12))
        except HTTPError as error:
            location = error.headers.get('Location', '')
            error.close()
            callback = urlsplit(location)
            returned = parse_qs(callback.query)
            if (rejected or error.code not in (302, 303) or callback._replace(query='', fragment='').geturl() != CALLBACK
                    or callback.fragment or returned.get('state') != [state]
                    or len(returned.get('code', [])) != 1):
                raise RuntimeError('unexpected callback response') from None
            payload = urlencode(dict(grant_type='authorization_code', client_id=CLIENT, code=returned['code'][0],
                                     redirect_uri=CALLBACK, code_verifier=verifier)).encode()
            with http.open(endpoint + 'token', payload, timeout=12) as response:
                result = json.load(response)
                return result['access_token'], monotonic() + result['expires_in']
        raise RuntimeError('no authorization code returned')

    def userinfo(token):
        try:
            with client().open(Request(endpoint+'userinfo', headers={'Authorization':'Bearer '+token}),
                               timeout=12) as response:
                return response.status
        except HTTPError as error:
            error.close()
            return error.code

    progress('old target password and OTP')
    old, old_deadline = exchange(username, password, second_factor=otp)
    progress('unrelated account login')
    other, _ = exchange(other_user, other_password)
    if (userinfo(old), userinfo(other)) != (200, 200):
        raise RuntimeError('expected live pre-reset account controls')

    progress('native reset request and captured message')
    link = capture_reset_link(issuer=issuer, smtp_port=smtp_port, smtp_cert=smtp_cert, smtp_key=smtp_key,
                              idp_ca=idp_ca, sender=sender, recipient=recipient, username=username)

    progress('open exact recovery link')
    http = client()
    destination = link
    for _ in range(4):
        try:
            reset = page(http.open(destination, timeout=12))
        except HTTPError as error:
            next_url = urljoin(destination,error.headers.get('Location',''))
            error.close()
            next_path = urlsplit(next_url)
            if (error.code not in (302,303) or next_path.geturl() == destination or next_path.fragment
                    or not next_url.startswith(issuer+'/login-actions/')
                    or next_path.path not in (base.path+'/login-actions/required-action',
                                              base.path+'/login-actions/action-token')):
                raise RuntimeError(f'unexpected recovery landing HTTP {error.code}') from None
            destination = next_url
            continue
        if 'password-new' in reset.inputs:
            break
        continuations = {candidate for candidate in reset.links if candidate
                         and candidate.startswith(issuer+'/login-actions/action-token?') and candidate != destination
                         and not urlsplit(candidate).fragment}
        if len(continuations) != 1:
            break
        destination = continuations.pop()
    else:
        raise RuntimeError('native recovery continuation limit')
    if 'password-new' not in reset.inputs or 'password-confirm' not in reset.inputs:
        raise RuntimeError('expected native password reset challenge')
    progress('submit verified native password form')
    new_password = token_urlsafe(32)
    payload = urlencode({'password-new':new_password,'password-confirm':new_password}).encode()
    try:
        completed = page(http.open(form_action(reset, issuer, 'required-action'), payload, timeout=12))
        if 'password-new' in completed.inputs:
            raise RuntimeError('native password reset did not complete')
    except HTTPError as error:
        location = urlsplit(error.headers.get('Location', ''))
        error.close()
        if error.code not in (302, 303) or not (
                location._replace(query='', fragment='').geturl() == CALLBACK
                or location.geturl().startswith(issuer+'/')):
            raise RuntimeError('unexpected reset result') from None
    progress('pre-reset session and other account controls')
    if monotonic() >= old_deadline or (userinfo(old), userinfo(other)) != (401, 200):
        raise RuntimeError('unexpected post-reset IdP session scope')
    progress('old password rejection and replacement OTP login')
    exchange(username, password, rejected=True)
    replacement, _ = exchange(username, new_password, second_factor=otp)
    progress('one-time link replay and replacement control')
    try:
        replayed = page(client().open(link, timeout=12))
        if 'password-new' in replayed.inputs:
            raise RuntimeError('used action link presented a password form')
    except HTTPError as error:
        error.close()
        if error.code not in (302, 303, 400, 401):
            raise RuntimeError('unexpected action link replay response') from None
    if (userinfo(replacement), userinfo(other)) != (200, 200):
        raise RuntimeError('replacement or other account session unexpectedly ended')
    return {'old_target_session': 401, 'replacement_session': 200, 'other_account': 200,
            'old_password':'REJECTED', 'mfa':'OTP_REQUIRED_ON_REPLACEMENT', 'used_link':'NO_RESET_FORM'}
