from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from tls_controls import check_tls_controls


class TLSControlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(cls.enterClassContext(TemporaryDirectory(prefix='pm01-ca-controls-')))

        def openssl(*args):
            subprocess.run(['openssl', *args], cwd=root, capture_output=True, check=True, timeout=10)

        def ca(name):
            openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', f'/CN={name}',
                    '-keyout', name + '.key', '-out', name + '.crt', '-addext', 'basicConstraints=critical,CA:TRUE')
            return root / (name + '.crt')

        def leaf(name, issuer, san):
            openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN={name}',
                    '-keyout', name + '.key', '-out', name + '.csr')
            ext = root / (name + '.ext')
            ext.write_text(f'basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n')
            openssl('x509', '-req', '-days', '1', '-in', name + '.csr', '-CA', issuer + '.crt', '-CAkey', issuer + '.key',
                    '-CAcreateserial', '-extfile', str(ext), '-out', name + '.crt')
            return root / (name + '.crt')

        cls.inputs = dict(trusted_ca=ca('primary'), independent_ca=ca('independent'),
                          trusted_leaf=leaf('valid', 'primary', 'IP:127.0.0.1'),
                          untrusted_leaf=leaf('untrusted', 'independent', 'IP:127.0.0.1'),
                          wrong_name_leaf=leaf('mismatch', 'primary', 'DNS:synthetic.invalid'))

    def test_correct_positive_and_independent_negative_inputs(self):
        self.assertEqual(set(check_tls_controls(**self.inputs).values()), {'INPUT-MATCH'})

    def test_swapped_controls_and_reused_files_fail(self):
        with self.assertRaisesRegex(ValueError, 'do not match'):
            check_tls_controls(**(self.inputs | {'untrusted_leaf': self.inputs['wrong_name_leaf'],
                                                 'wrong_name_leaf': self.inputs['untrusted_leaf']}))
        with self.assertRaisesRegex(ValueError, 'distinct'):
            check_tls_controls(**(self.inputs | {'wrong_name_leaf': self.inputs['trusted_leaf']}))
