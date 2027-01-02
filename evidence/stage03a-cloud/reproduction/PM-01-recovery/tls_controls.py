"""Offline precheck for three disposable SMTP leaf/CA profiles; opens no sockets.

This checks certificate inputs, not Keycloak's effective trust store or its TLS
behavior. Both CA files must be independent, dedicated synthetic roots.
"""
from pathlib import Path
import subprocess


def check_tls_controls(*, trusted_ca, independent_ca, trusted_leaf, untrusted_leaf, wrong_name_leaf):
    paths = tuple(Path(p) for p in (trusted_ca, independent_ca, trusted_leaf, untrusted_leaf, wrong_name_leaf))
    if any(not p.is_absolute() or not p.is_file() for p in paths) or len({p.resolve() for p in paths}) != 5:
        raise ValueError('expected five distinct absolute disposable certificate files')
    trusted_ca, independent_ca, trusted_leaf, untrusted_leaf, wrong_name_leaf = paths

    def verify(ca, leaf, *, check_ip, valid):
        argv = ['openssl', 'verify', '-no-CAfile', '-no-CApath', '-no-CAstore', '-CAfile', str(ca), '-purpose', 'sslserver']
        if check_ip:
            argv.extend(('-verify_ip', '127.0.0.1'))
        try:
            status = subprocess.run([*argv, str(leaf)], stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=5, check=False).returncode
        except (OSError, subprocess.TimeoutExpired):
            raise ValueError('offline OpenSSL certificate verification unavailable') from None
        if status != (0 if valid else 2):
            raise ValueError('SMTP certificate controls do not match their expected trust and name profiles')

    verify(trusted_ca, trusted_leaf, check_ip=True, valid=True)
    verify(independent_ca, untrusted_leaf, check_ip=True, valid=True)
    verify(trusted_ca, untrusted_leaf, check_ip=False, valid=False)
    verify(trusted_ca, wrong_name_leaf, check_ip=False, valid=True)
    verify(trusted_ca, wrong_name_leaf, check_ip=True, valid=False)
    return {'trusted': 'INPUT-MATCH', 'reject-untrusted-ca': 'INPUT-MATCH', 'reject-wrong-name': 'INPUT-MATCH'}
