"""Generate a disposable *mail-only* realm import in memory, never install it.

This fixture verifies mail wiring, not the final recovery policy. In particular
it has no application-side rate gate, post-reset revoke hook or OA integration.
"""
import re
from secrets import token_urlsafe

from capture import mailbox
from native_request import CALLBACK, CLIENT

REALM = 'pm01-recovery-mail-synthetic'


def mail_only_realm(smtp_port, sender, recipient, username):
    if (type(smtp_port) is not int or not 1024 < smtp_port <= 65535 or smtp_port in (3443, 3543, 5432, 8080, 8443)
            or mailbox(sender) == mailbox(recipient) or not isinstance(username, str)
            or not re.fullmatch(r'pm01-[a-z0-9-]{1,50}', username)):
        raise ValueError('invalid disposable recovery realm inputs')
    return {
        'realm': REALM, 'enabled': True, 'sslRequired': 'all', 'registrationAllowed': False, 'loginTheme': 'keycloak',
        'resetPasswordAllowed': True, 'actionTokenGeneratedByUserLifespan': 300,
        'smtpServer': {'host': '127.0.0.1', 'port': str(smtp_port), 'from': sender,
                       'auth': 'false', 'ssl': 'false', 'starttls': 'true', 'debug': 'false'},
        'clients': [{'clientId': CLIENT, 'enabled': True, 'protocol': 'openid-connect', 'publicClient': True,
                     'standardFlowEnabled': True, 'directAccessGrantsEnabled': False, 'implicitFlowEnabled': False,
                     'serviceAccountsEnabled': False, 'redirectUris': [CALLBACK],
                     'attributes': {'pkce.code.challenge.method': 'S256'}}],
        'users': [{'username': username, 'firstName': 'Synthetic', 'lastName': 'Mail',
                   'email': recipient, 'emailVerified': True, 'enabled': True,
                   'credentials': [{'type': 'password', 'value': token_urlsafe(32), 'temporary': False}]}],
    }
