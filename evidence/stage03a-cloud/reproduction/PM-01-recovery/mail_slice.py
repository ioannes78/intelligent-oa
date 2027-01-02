"""First recovery slice: validate captured mail without following or returning a link.

No CLI, socket, HTTP implementation or lifecycle management. A separately
approved fixture owns the new inbox, STARTTLS listener and one bounded native
forgot-password request. Its request callback may not follow the recovery link.
"""
import time

from capture import Inbox, mailbox
from recovery_link import recover_url, provider_for


class MailSliceError(RuntimeError):
    """Fixed diagnostic without a message, URL or underlying exception."""


def check_recovery_mail(inbox, recipient, issuer, request_once, *, wait_seconds=3, clock=time.monotonic, sleep=time.sleep):
    try:
        provider_for(issuer)
        if (not isinstance(inbox, Inbox) or inbox.recipients != {mailbox(recipient)}
                or type(wait_seconds) is not int or not 0 <= wait_seconds <= 5 or not callable(request_once)):
            raise ValueError
    except (ValueError, TypeError):
        raise MailSliceError('invalid synthetic mail slice inputs') from None
    with inbox.lock:
        if inbox.closed or inbox.messages or inbox.last:
            raise MailSliceError('expected a new per-run synthetic inbox')
    try:
        # Callback submits one native request to the fixture and returns only True on expected response.
        if request_once() is not True:
            raise MailSliceError('native recovery request not confirmed')
    except Exception:
        raise MailSliceError('native recovery request not confirmed') from None
    deadline = clock() + wait_seconds
    for _ in range(wait_seconds * 20 + 1):
        message = inbox.take(recipient)
        if message is not None:
            break
        remaining = deadline - clock()
        if remaining <= 0:
            break
        sleep(min(remaining, 0.05))
    if message is None:
        raise MailSliceError('no message for the expected synthetic recipient')
    try:
        recover_url(message, issuer)
    except ValueError:
        raise MailSliceError('captured message failed link validation') from None
    return {'mail': 'CAPTURED-FOR-EXPECTED-RECIPIENT', 'link': 'VALIDATED-NOT-FOLLOWED'}
