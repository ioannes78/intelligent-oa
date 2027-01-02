"""Synthetic STARTTLS tests using AF_UNIX socket pairs; no listening port or IdP."""
from contextlib import contextmanager
from pathlib import Path
import smtplib
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from capture import Inbox, LoopbackCapture, serve_connection

FROM = 'sender@oa.invalid'
TO = 'fixture@oa.invalid'
BODY = b'Subject: synthetic fixture\r\n\r\nfixture only\r\n.dotted\r\n'


class CaptureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = cls.enterClassContext(tempfile.TemporaryDirectory(prefix='oa-capture-test-'))
        cert, key = (Path(folder) / name for name in ('cert.pem', 'key.pem'))
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-out', cert, '-keyout', key], check=True, capture_output=True, timeout=15)
        cls.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server.minimum_version = ssl.TLSVersion.TLSv1_2
        cls.server.load_cert_chain(cert, key)
        cls.client = ssl.create_default_context(cafile=cert)

    def setUp(self):
        self.now = 0
        self.inbox = Inbox(FROM, (TO,), clock=lambda: self.now)
        self.addCleanup(self.inbox.clear)

    @contextmanager
    def session(self, hostname='127.0.0.1'):
        server, client = socket.socketpair()
        thread = threading.Thread(target=serve_connection, args=(server, self.server, self.inbox))
        thread.start()
        smtp = smtplib.SMTP(timeout=3, local_hostname='synthetic.invalid')
        client.settimeout(3)
        smtp.sock = client
        smtp._host = hostname  # SMTP.starttls performs hostname validation via this field.
        try:
            self.assertEqual(smtp.getreply()[0], 220)
            self.assertEqual(smtp.ehlo()[0], 250)
            yield smtp
        finally:
            smtp.close()
            client.close()
            thread.join(5)
            self.assertFalse(thread.is_alive())

    def message(self, smtp, data=BODY):
        self.assertEqual(smtp.mail(FROM)[0], 250)
        self.assertEqual(smtp.rcpt(TO)[0], 250)
        return smtp.data(data)[0]

    def test_requires_starttls_then_a_new_greeting(self):
        with self.session() as smtp:
            self.assertEqual(smtp.mail(FROM)[0], 530)
            self.assertEqual(smtp.starttls(context=self.client)[0], 220)
            self.assertEqual(smtp.mail(FROM)[0], 503)
            self.assertEqual(smtp.ehlo()[0], 250)
            self.assertEqual(self.message(smtp), 250)
        self.assertEqual(self.inbox.take(TO), BODY)
        self.assertIsNone(self.inbox.take(TO))

    def test_rejects_untrusted_ca(self):
        with self.session() as smtp:
            with self.assertRaises(ssl.SSLCertVerificationError):
                smtp.starttls(context=ssl.create_default_context())
        self.assertFalse(self.inbox.messages)
        self.assertEqual(self.inbox.counts()['certificate_alerts'], 1)

    def test_rejects_wrong_certificate_name(self):
        with self.session(hostname='localhost') as smtp:
            with self.assertRaises(ssl.SSLCertVerificationError):
                smtp.starttls(context=self.client)
        self.assertEqual(self.inbox.counts()['certificate_alerts'], 1)

    def test_rejects_unlisted_sender_external_and_second_recipient(self):
        with self.session() as smtp:
            smtp.starttls(context=self.client)
            smtp.ehlo()
            self.assertEqual(smtp.mail('outsider@oa.invalid')[0], 550)
            self.assertEqual(smtp.rcpt(TO)[0], 503)
            self.assertEqual(smtp.mail(FROM)[0], 250)
            self.assertEqual(smtp.rcpt('nobody@oa.invalid')[0], 550)
            self.assertEqual(smtp.rcpt('out@example.org')[0], 550)
            self.assertEqual(smtp.rcpt(TO)[0], 250)
            self.assertEqual(smtp.rcpt(TO)[0], 503)
            self.assertEqual(smtp.rset()[0], 250)
            with self.assertRaises(smtplib.SMTPDataError) as error:
                smtp.data(BODY)
            self.assertEqual(error.exception.smtp_code, 503)
        self.assertFalse(self.inbox.messages)

    def test_limits_capture_across_connections_and_consumption(self):
        with self.session() as smtp:
            smtp.starttls(context=self.client)
            smtp.ehlo()
            self.assertEqual(self.message(smtp), 250)
        self.assertEqual(self.inbox.take(TO), BODY)
        with self.session() as smtp:
            smtp.starttls(context=self.client)
            smtp.ehlo()
            self.now = 59
            self.assertEqual(self.message(smtp), 452)
            self.assertEqual(self.inbox.counts(), {
                'connections': 2, 'starttls_attempts': 2, 'tls_established': 2, 'certificate_alerts': 0,
                'mail_commands': 2, 'data_commands': 2,
                'captured': 1, 'capture_limit_rejected': 1,
            })
            self.now = 60
            self.assertEqual(self.message(smtp), 250)
        self.now = 360
        self.assertIsNone(self.inbox.take(TO))

    def test_rejects_oversize_body(self):
        with self.session() as smtp:
            smtp.starttls(context=self.client)
            smtp.ehlo()
            self.assertEqual(self.message(smtp, (b'x' * 900 + b'\r\n') * 74), 552)
        self.assertFalse(self.inbox.messages)

    def test_constructor_requests_only_fixed_ipv4_loopback_and_close_clears(self):
        with patch('socketserver.TCPServer.__init__', return_value=None) as parent:
            capture = LoopbackCapture(15587, self.server, self.inbox)
            self.assertEqual(parent.call_args.args[0], ('127.0.0.1', 15587))
            with self.assertRaises(ValueError):
                LoopbackCapture(25, self.server, self.inbox)
        self.assertTrue(self.inbox.put(TO.encode(), BODY))
        with patch('socketserver.TCPServer.server_close') as close:
            capture.server_close()
            close.assert_called_once()
        self.assertFalse(self.inbox.messages)
        self.assertFalse(self.inbox.put(TO.encode(), BODY))


if __name__ == '__main__':
    unittest.main()
