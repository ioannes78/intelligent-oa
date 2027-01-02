from email.message import EmailMessage
from html import escape
import unittest

from recovery_link import recover_url

ISSUER = 'https://127.0.0.1:15443/realms/pm01-synthetic'
BASE = ISSUER + '/login-actions/action-token'
LINK = BASE + '?key=fictional-data&client_id=oa-pm01-human&tab_id=synthetic'


def message(*links, html=False):
    msg = EmailMessage()
    msg.set_content('\n'.join(links))
    if html:
        msg.add_alternative(''.join(f'<a href="{escape(link, quote=True)}">fixture</a>' for link in links), subtype='html')
    return msg.as_bytes()


class RecoveryLinkTest(unittest.TestCase):
    def test_multipart_deduplicates_single_link(self):
        self.assertEqual(recover_url(message(LINK, html=True), ISSUER), LINK)

    def test_accepts_keycloak_execution_uuid_in_the_fixed_realm(self):
        link = LINK + '&client_data=synthetic&execution=123e4567-e89b-12d3-a456-426614174000'
        self.assertEqual(recover_url(message(link, html=True), ISSUER), link)

    def test_rejects_invalid_or_repeated_execution(self):
        for execution in ('', 'https%3A%2F%2Fexternal.invalid', 'not-a-uuid',
                          '123e4567-e89b-12d3-a456-426614174000&execution=123e4567-e89b-12d3-a456-426614174000'):
            with self.assertRaises(ValueError):
                recover_url(message(LINK + '&execution=' + execution), ISSUER)

    def test_rejects_non_fixture_link(self):
        for bad in [LINK.replace('https:', 'http:'), LINK.replace('127.0.0.1', 'localhost'),
                    LINK.replace('pm01-synthetic', 'foreign'), LINK.replace('oa-pm01-human', 'foreign-client'),
                    LINK.replace('127.0.0.1:15443', '127.0.0.1:15444'), LINK + '#fragment', LINK + '&key=duplicate',
                    LINK + '&redirect_uri=https://external.invalid/', LINK.replace('/login-actions/', '/other/login-actions/')]:
            with self.subTest(kind=bad.split('?')[0]):
                with self.assertRaisesRegex(ValueError, '^message lacks one approved synthetic recovery URL$'):
                    recover_url(message(bad, html=True), ISSUER)

    def test_rejects_ambiguous_and_missing_links(self):
        for links in [(), (LINK, LINK.replace('fictional-data', 'second-link'))]:
            with self.assertRaises(ValueError):
                recover_url(message(*links, html=True), ISSUER)

    def test_rejects_non_exact_issuer(self):
        for issuer in [ISSUER + '/', ISSUER.replace('https:', 'http:'), ISSUER + '?q=x', ISSUER.replace(':15443', '')]:
            with self.assertRaises(ValueError):
                recover_url(message(LINK), issuer)

    def test_validation_failures_do_not_include_key(self):
        with self.assertRaises(ValueError) as caught:
            recover_url(message(LINK + '&unexpected=opaque'), ISSUER)
        self.assertNotIn('fictional-data', str(caught.exception))


if __name__ == '__main__':
    unittest.main()
