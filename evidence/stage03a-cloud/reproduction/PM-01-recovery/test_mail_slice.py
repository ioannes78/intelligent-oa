import unittest
from unittest.mock import Mock

from capture import Inbox
from mail_slice import MailSliceError, check_recovery_mail


class MailSliceTest(unittest.TestCase):
    issuer = 'https://127.0.0.1:3543/realms/pm01-synthetic'
    address = 'target@pm01.invalid'

    def setUp(self):
        self.inbox = Inbox('sender@pm01.invalid', [self.address])
        self.addCleanup(self.inbox.clear)
        self.message = ('Content-Type: text/plain\r\n\r\n' + self.issuer
                        + '/login-actions/action-token?key=synthetic-marker&client_id=oa-pm01-human\r\n').encode()

    def capture(self, message):
        return self.inbox.put(self.address.encode(), message)

    def test_status_only_and_exactly_one_request(self):
        submit = Mock(side_effect=lambda: self.capture(self.message))
        result = check_recovery_mail(self.inbox, self.address, self.issuer, submit, wait_seconds=0)
        self.assertEqual(result, {'mail': 'CAPTURED-FOR-EXPECTED-RECIPIENT', 'link': 'VALIDATED-NOT-FOLLOWED'})
        submit.assert_called_once_with()
        self.assertIsNone(self.inbox.take(self.address))

    def test_requires_fresh_inbox_and_fixed_issuer_before_callback(self):
        submit = Mock()
        with self.assertRaisesRegex(MailSliceError, 'invalid synthetic mail slice inputs'):
            check_recovery_mail(self.inbox, self.address, self.issuer.replace('127.0.0.1', 'localhost'), submit)
        multi = Inbox('sender@pm01.invalid', [self.address, 'other@pm01.invalid'])
        self.addCleanup(multi.clear)
        with self.assertRaisesRegex(MailSliceError, 'invalid synthetic mail slice inputs'):
            check_recovery_mail(multi, self.address, self.issuer, submit)
        self.capture(self.message)
        with self.assertRaisesRegex(MailSliceError, 'expected a new per-run synthetic inbox'):
            check_recovery_mail(self.inbox, self.address, self.issuer, submit)
        submit.assert_not_called()

    def test_missing_mail_fails_and_does_not_retry_submission(self):
        submit = Mock(return_value=True)
        with self.assertRaisesRegex(MailSliceError, 'no message for the expected synthetic recipient'):
            check_recovery_mail(self.inbox, self.address, self.issuer, submit, wait_seconds=0)
        submit.assert_called_once_with()

    def test_invalid_mail_and_client_failure_do_not_expose_raw_details(self):
        submit = Mock(side_effect=ValueError('synthetic-marker'))
        with self.assertRaisesRegex(MailSliceError, '^native recovery request not confirmed$'):
            check_recovery_mail(self.inbox, self.address, self.issuer, submit, wait_seconds=0)
        with self.assertRaisesRegex(MailSliceError, '^captured message failed link validation$'):
            check_recovery_mail(self.inbox, self.address, self.issuer,
                                lambda: self.capture(self.message.replace(b'oa-pm01-human', b'wrong')), wait_seconds=0)
