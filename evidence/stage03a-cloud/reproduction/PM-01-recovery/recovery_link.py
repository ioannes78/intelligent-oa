"""In-process extraction of one fixed-realm recovery URL; no network or output."""
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
import re
from urllib.parse import parse_qsl, urlsplit

from capture import MAX_MESSAGE

TEXT_URL = re.compile(r'https?://[^\s<>"\']+', re.I)
EXECUTION_UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
REALM = re.compile(r'/realms/[A-Za-z0-9][A-Za-z0-9._-]{0,127}')


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.values = []

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.values.extend(value for name, value in attrs if name == 'href' and value is not None)


def provider_for(issuer):
    if not isinstance(issuer, str):
        raise ValueError('expected the synthetic HTTPS issuer')
    provider = urlsplit(issuer)
    if (provider.scheme != 'https' or provider.hostname != '127.0.0.1' or provider.port is None
            or provider.netloc != f'127.0.0.1:{provider.port}' or not 1024 < provider.port <= 65535
            or not REALM.fullmatch(provider.path) or provider.query or provider.fragment
            or issuer != f'https://{provider.netloc}{provider.path}'):
        raise ValueError('expected the synthetic HTTPS issuer')
    return provider


def recover_url(message, issuer, client_id='oa-pm01-human'):
    """Return one in-memory HTTPS recovery URL or raise a constant error."""
    try:
        if not isinstance(message, bytes) or not 0 < len(message) <= MAX_MESSAGE:
            raise ValueError
        provider = provider_for(issuer)
        parsed = BytesParser(policy=policy.default).parsebytes(message)
        found = set()
        for part in parsed.walk():
            if part.get_content_disposition() == 'attachment' or part.get_content_type() not in ('text/plain', 'text/html'):
                continue
            text = part.get_content()
            if part.get_content_type() == 'text/html':
                source = Links()
                source.feed(text)
                candidates = source.values
            else:
                candidates = TEXT_URL.findall(text)
            for url in candidates:
                if not isinstance(url, str) or 'login-actions/action-token' not in url:
                    continue
                if (len(url) > 8192 or any(x.isspace() or x in '\\<>\"\'' for x in url)
                        or not url.startswith(f'https://{provider.netloc}/')):
                    raise ValueError
                candidate = urlsplit(url)
                if (candidate.scheme != 'https' or candidate.netloc != provider.netloc or candidate.fragment
                        or candidate.path != provider.path + '/login-actions/action-token'):
                    raise ValueError
                query = parse_qsl(candidate.query, keep_blank_values=True, strict_parsing=True, max_num_fields=5)
                fields = dict(query)
                if (len(query) != len(fields) or set(fields) - {'key', 'client_id', 'tab_id', 'client_data', 'execution'}
                        or not all(fields.values()) or fields.get('client_id') != client_id or 'key' not in fields
                        or ('execution' in fields and not EXECUTION_UUID.fullmatch(fields['execution']))):
                    raise ValueError
                found.add(url)
        if len(found) != 1:
            raise ValueError
        return found.pop()
    except (ValueError, TypeError, LookupError, RecursionError):
        raise ValueError('message lacks one approved synthetic recovery URL') from None
