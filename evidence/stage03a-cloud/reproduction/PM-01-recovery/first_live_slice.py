"""Explicit, in-process driver for the first Keycloak recovery-mail slice.

Only an already-approved lab fixture should call this function: the caller must
verify the exact Keycloak SMTP egress and trust policy *before* calling. This
module does not start, configure or trust a Keycloak instance on its own.
"""
import ssl
from threading import Thread

from capture import Inbox, LoopbackCapture
from mail_slice import check_recovery_mail
from native_request import submit_native_once
from realm_fixture import REALM
from recovery_link import provider_for


def run_reviewed_mail_slice(*, issuer, smtp_port, smtp_cert, smtp_key, idp_ca,
                            sender, recipient, username, expected='trusted', run_approved=False):
    # Explicit opt-in is not proof of approval or network containment.
    if run_approved is not True:
        raise ValueError('approved isolated recovery fixture required')
    if expected not in ('trusted', 'reject-untrusted-ca', 'reject-wrong-name'):
        raise ValueError('unknown SMTP control')
    provider = provider_for(issuer)
    if provider.path != f'/realms/{REALM}':
        raise ValueError('dedicated recovery mail realm required')
    if smtp_port == provider.port:
        raise ValueError('SMTP and HTTPS endpoints must be distinct')
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(smtp_cert, smtp_key)
    inbox = Inbox(sender, [recipient])
    with LoopbackCapture(smtp_port, tls, inbox) as server:
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, name='pm01-smtp-capture')
        thread.start()
        try:
            if expected == 'trusted':
                result = check_recovery_mail(inbox, recipient, issuer, lambda: submit_native_once(issuer, idp_ca, username))
            else:
                if submit_native_once(issuer, idp_ca, username) is not True:
                    raise RuntimeError('native recovery request not confirmed')
                result = {'mail': 'NONE', 'link': 'NOT-RUN'}
        finally:
            # The real fixture bounds each SMTP dialogue; do not report success before close.
            server.shutdown()
            thread.join()
    counts = inbox.counts()
    trusted = int(expected == 'trusted')
    if counts != {'connections': 1, 'starttls_attempts': 1, 'tls_established': trusted,
                  'certificate_alerts': 1 - trusted, 'mail_commands': trusted, 'data_commands': trusted,
                  'captured': trusted, 'capture_limit_rejected': 0}:
        raise RuntimeError('unexpected SMTP activity in the single-request slice')
    return result | {'listener': 'CLOSED', 'smtp_control': expected, 'smtp_counts': counts}
