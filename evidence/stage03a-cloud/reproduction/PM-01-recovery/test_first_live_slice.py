from email.message import Message
from pathlib import Path
import ssl
import unittest
from unittest.mock import MagicMock, Mock, patch
from urllib.parse import parse_qs, urlsplit

from first_live_slice import run_reviewed_mail_slice
from native_request import CALLBACK, GENERIC_CONFIRMATION, NativeRequestError, reset_url, submit_native_once
from realm_fixture import REALM, mail_only_realm, recovery_policy_realm, scoped_recovery_realm

ISSUER = f'https://127.0.0.1:3543/realms/{REALM}'
STRICT_TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ACTION = ISSUER + '/login-actions/reset-credentials?client_id=oa-pm01-human'


def html(markup='', status=200):
    result = Mock(status=status)
    result.headers = Message()
    result.headers['Content-Type'] = 'text/html; charset=utf-8'
    result.read.return_value = markup.encode()
    wrapper = MagicMock()
    wrapper.__enter__.return_value = result
    return wrapper


class NativeRequestTest(unittest.TestCase):
    def test_native_submission_once_without_link_navigation(self):
        with patch('native_request.ssl.create_default_context', return_value=STRICT_TLS) as trust, patch('native_request.build_opener') as opener:
            http = opener.return_value
            http.open.side_effect = [html(f'<a href="{ACTION}">Reset</a>'),
                                     html(f'<form method="post" action="{ACTION}"></form>'), html()]
            self.assertTrue(submit_native_once(ISSUER, Path('/temp/disposable-ca.crt'), 'pm01-mail'))
            trust.assert_called_once_with(cafile=Path('/temp/disposable-ca.crt'))
            auth, open_reset, submit = [call.args for call in http.open.call_args_list]
        query = parse_qs(urlsplit(auth[0]).query)
        self.assertEqual(query['redirect_uri'], [CALLBACK])
        self.assertEqual(query['code_challenge_method'], ['S256'])
        self.assertEqual(len(query['code_challenge'][0]), 43)
        self.assertEqual(open_reset, (ACTION, None))
        self.assertEqual(submit, (ACTION, b'username=pm01-mail'))

    def test_policy_probe_accepts_synthetic_email_alias_and_requires_generic_confirmation(self):
        with patch('native_request.ssl.create_default_context', return_value=STRICT_TLS), patch('native_request.build_opener') as opener:
            http = opener.return_value
            http.open.side_effect = [html(f'<a href="{ACTION}">Reset</a>'),
                                     html(f'<form method="post" action="{ACTION}"></form>'),
                                     html(f'<p>{GENERIC_CONFIRMATION}</p>')]
            self.assertTrue(submit_native_once(ISSUER, Path('/temp/disposable-ca.crt'), 'target@oa.invalid',
                                               require_generic_confirmation=True))
            self.assertEqual(http.open.call_args.args[1], b'username=target%40oa.invalid')
        with self.assertRaises(NativeRequestError):
            submit_native_once(ISSUER, Path('/temp/disposable-ca.crt'), 'target@example.com')

    def test_target_exact_path_origin_and_realm(self):
        self.assertEqual(reset_url(ACTION, ISSUER), ACTION)
        for value in (ACTION.replace('127.0.0.1', 'localhost'), ACTION.replace('3543', '3443'),
                      ACTION.replace(REALM, 'master'), ACTION.replace('reset-credentials', 'action-token'),
                      ACTION + '#private', '\\' + ACTION, ACTION.split('?')[0]):
            self.assertIsNone(reset_url(value, ISSUER))

    def test_ambiguous_form_redirect_and_raw_details_fail_closed(self):
        link = html(f'<a href="{ACTION}">Reset</a>')
        for response, expected in [(html(f'<form method="post" action="{ACTION}"></form>' * 2), 2),
                                   (html(status=302), 2), (ValueError('must not leak'), 2)]:
            with self.subTest(expected=expected), patch('native_request.ssl.create_default_context', return_value=STRICT_TLS), patch('native_request.build_opener') as opener:
                http = opener.return_value
                http.open.side_effect = [link, response]
                with self.assertRaisesRegex(NativeRequestError, '^native recovery request did not return the expected synthetic flow$'):
                    submit_native_once(ISSUER, Path('/temp/ca.crt'), 'pm01-mail')
                self.assertEqual(http.open.call_count, expected)


class FirstLiveSliceTest(unittest.TestCase):
    params = dict(issuer=ISSUER, smtp_port=3525, smtp_cert='/tmp/cert', smtp_key='/tmp/key', idp_ca='/tmp/ca',
                  sender='sender@oa.invalid', recipient='target@oa.invalid', username='pm01-mail')

    def test_default_and_shared_port_do_not_bind(self):
        with patch('first_live_slice.LoopbackCapture') as listener:
            with self.assertRaisesRegex(ValueError, 'approved isolated recovery fixture required'):
                run_reviewed_mail_slice(**self.params)
            with self.assertRaisesRegex(ValueError, 'must be distinct'):
                run_reviewed_mail_slice(**(self.params | {'smtp_port': 3543}), run_approved=True)
            with self.assertRaisesRegex(ValueError, 'dedicated recovery mail realm required'):
                run_reviewed_mail_slice(**(self.params | {'issuer': ISSUER.replace(REALM, 'master')}), run_approved=True)
            listener.assert_not_called()

    def test_realm_is_disposable_and_smtp_is_fixed(self):
        args = (3525, 'sender@oa.invalid', 'target@oa.invalid', 'pm01-mail')
        realm = mail_only_realm(*args)
        self.assertEqual(realm['realm'], REALM)
        self.assertEqual(realm['actionTokenGeneratedByUserLifespan'], 300)
        self.assertEqual(realm['smtpServer'], {'host':'127.0.0.1', 'port':'3525', 'from':'sender@oa.invalid',
                                              'auth':'false', 'ssl':'false', 'starttls':'true', 'debug':'false'})
        self.assertNotEqual(realm['users'][0]['credentials'][0]['value'], mail_only_realm(*args)['users'][0]['credentials'][0]['value'])
        for rejected in ((3543, *args[1:]), (3525, args[1], 'someone@example.com', args[3])):
            with self.assertRaises(ValueError):
                mail_only_realm(*rejected)

    def test_policy_fixtures_keep_native_cooldown_and_isolate_scoped_action(self):
        args = (3525, 'sender@oa.invalid', 'target@oa.invalid', 'pm01-mail')
        realm = recovery_policy_realm(*args)
        flow, = realm['authenticationFlows']
        self.assertEqual(realm['resetCredentialsFlow'], flow['alias'])
        email = flow['authenticationExecutions'][1]
        self.assertEqual(email['authenticator'], 'reset-credential-email')
        cooldown, = realm['authenticatorConfig']
        self.assertEqual(email['authenticatorConfig'], cooldown['alias'])
        self.assertEqual(cooldown['config']['emailResendCooldownSeconds'], '60')
        scoped = scoped_recovery_realm(*args)
        self.assertEqual(scoped['authenticationFlows'][0]['authenticationExecutions'][-1]['authenticator'],
                         'pm01-synthetic-reset-password')
        self.assertFalse(scoped['requiredActions'][0]['defaultAction'])
        self.assertEqual(flow['authenticationExecutions'][-1]['authenticator'], 'reset-password')

    def test_negative_controls_require_specific_transport_evidence(self):
        for label in ('reject-untrusted-ca', 'reject-wrong-name'):
            for event in ('certificate-alert', 'no-contact', 'socket-closed', 'accepted'):
                with (self.subTest(label=label, event=event), patch('first_live_slice.ssl.SSLContext'),
                      patch('first_live_slice.LoopbackCapture') as listener, patch('first_live_slice.Thread'),
                      patch('first_live_slice.submit_native_once') as submit):
                    def request(*_):
                        inbox = listener.call_args.args[2]
                        if event != 'no-contact':
                            inbox.count_protocol('connections')
                            inbox.count_protocol('starttls_attempts')
                        if event == 'certificate-alert':
                            inbox.count_protocol('certificate_alerts')
                        if event == 'accepted':
                            inbox.count_protocol('tls_established')
                        return True
                    submit.side_effect = request
                    if event == 'certificate-alert':
                        result = run_reviewed_mail_slice(**self.params, expected=label, run_approved=True)
                        self.assertEqual((result['smtp_control'], result['mail']), (label, 'NONE'))
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'unexpected SMTP activity'):
                            run_reviewed_mail_slice(**self.params, expected=label, run_approved=True)
                    submit.assert_called_once()
                    listener.return_value.__exit__.assert_called_once()

    def test_cleanup_on_success_failed_request_and_masked_duplicate(self):
        for outcome in ('ok', 'failed-request', 'duplicate'):
            with (self.subTest(outcome=outcome), patch('first_live_slice.ssl.SSLContext'),
                  patch('first_live_slice.LoopbackCapture') as listener, patch('first_live_slice.Thread') as worker,
                  patch('first_live_slice.check_recovery_mail') as mail, patch('first_live_slice.submit_native_once') as submit):
                server = listener.return_value.__enter__.return_value
                def probe(inbox, recipient, issuer, request):
                    self.assertEqual((recipient, issuer), (self.params['recipient'], ISSUER))
                    request()
                    if outcome == 'failed-request':
                        raise NativeRequestError('fixed failure')
                    for name in ('connections', 'starttls_attempts', 'tls_established', 'mail_commands', 'data_commands'):
                        inbox.count_protocol(name)
                    self.assertTrue(inbox.put(recipient.encode(), b'synthetic content'))
                    if outcome == 'duplicate':
                        inbox.count_protocol('mail_commands')
                        inbox.count_protocol('data_commands')
                        self.assertFalse(inbox.put(recipient.encode(), b'not counted as captured'))
                    return {'link': 'VALIDATED-NOT-FOLLOWED'}
                mail.side_effect = probe
                if outcome == 'failed-request':
                    with self.assertRaises(NativeRequestError):
                        run_reviewed_mail_slice(**self.params, run_approved=True)
                elif outcome == 'duplicate':
                    with self.assertRaisesRegex(RuntimeError, 'unexpected SMTP activity'):
                        run_reviewed_mail_slice(**self.params, run_approved=True)
                else:
                    result = run_reviewed_mail_slice(**self.params, run_approved=True)
                    self.assertEqual(result['listener'], 'CLOSED')
                    self.assertEqual(result['smtp_counts']['captured'], 1)
                    self.assertEqual(result['smtp_counts']['capture_limit_rejected'], 0)
                submit.assert_called_once_with(ISSUER, '/tmp/ca', 'pm01-mail')
                server.shutdown.assert_called_once_with()
                worker.return_value.join.assert_called_once_with()
                listener.return_value.__exit__.assert_called_once()
