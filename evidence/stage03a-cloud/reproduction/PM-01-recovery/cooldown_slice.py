"""Verify Keycloak's declared 60-second cooldown using native requests and SMTP counts."""
from concurrent.futures import ThreadPoolExecutor
import ssl
from threading import Barrier, Thread
from time import monotonic, sleep

from capture import Inbox, LoopbackCapture
from native_request import submit_native_once
from realm_fixture import REALM
from recovery_link import provider_for, recover_url


def run_cooldown_slice(*, issuer, smtp_port, smtp_cert, smtp_key, idp_ca, sender, recipient,
                       username, disabled, missing, run_approved=False):
    provider = provider_for(issuer)
    if run_approved is not True or provider.path != f'/realms/{REALM}' or provider.port == smtp_port:
        raise ValueError('approved isolated recovery fixture required')
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(smtp_cert, smtp_key)
    inbox = Inbox(sender, (recipient,))

    def request(login, synchronize=None):
        submit_native_once(issuer, idp_ca, login, require_generic_confirmation=True,
                           before_submit=synchronize, request_timeout=12)

    def require_counts(expected):
        counts = inbox.counts()
        if any(count != (0 if key in ('certificate_alerts', 'capture_limit_rejected') else expected)
               for key, count in counts.items()):
            raise RuntimeError('unexpected aggregate SMTP activity')
        return counts

    def check_link():
        message = inbox.take(recipient)
        if message is None:
            raise RuntimeError('expected a synthetic message')
        recover_url(message, issuer)

    with LoopbackCapture(smtp_port, tls, inbox) as server:
        worker = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05})
        worker.start()
        try:
            request(missing)
            request(disabled)
            require_counts(0)
            barrier = Barrier(2, timeout=15)
            submission_start = monotonic()
            with ThreadPoolExecutor(max_workers=2) as requests:
                attempts = [requests.submit(request, login, barrier.wait) for login in (username, recipient)]
                for attempt in attempts:
                    attempt.result()
            first_complete = monotonic()
            require_counts(1)
            check_link()
            # Probe beyond the stock 30 seconds but inside the declared 60-second window.
            sleep(max(0, submission_start + 34 - monotonic()))
            request(recipient)
            if monotonic() >= submission_start + 60:
                raise RuntimeError('within-window proof exceeded its time bound')
            require_counts(1)
            sleep(max(0, first_complete + 61 - monotonic()))
            request(username)
            counts = require_counts(2)
            check_link()
        finally:
            server.shutdown()
            worker.join()
    return {'public_confirmation':'SAME-GENERIC-200', 'concurrent_aliases':'ONE-SMTP-DELIVERY',
            'within_window':'NO-ADDITIONAL-SMTP-CONNECTION', 'after_window':'ONE-NEW-DELIVERY',
            'links':'VALIDATED-NOT-FOLLOWED', 'smtp_counts':counts, 'listener':'CLOSED'}
