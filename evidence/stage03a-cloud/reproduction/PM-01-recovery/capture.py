"""Disposable STARTTLS SMTP sink. No CLI, forwarding, persistence or management endpoint."""
import re
import socketserver
import ssl
import threading
import time

ADDRESS = re.compile(rb'[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.invalid', re.I)
MAX_LINE = 1000
MAX_MESSAGE = 64 * 1024
MAX_SESSION_SECONDS = 12
WINDOW_SECONDS = 60
MAX_CAPTURE_AGE = 300


def mailbox(value):
    if not isinstance(value, str) or not value.isascii() or not ADDRESS.fullmatch(value.encode()):
        raise ValueError('expected a synthetic .invalid mailbox')
    return value.lower().encode()


class Inbox:
    """Bounded in-memory state; one slot per allowlisted recipient and no public read path."""
    def __init__(self, sender, recipients, clock=time.monotonic):
        self.sender = mailbox(sender)
        self.recipients = frozenset(map(mailbox, recipients))
        if not 1 <= len(self.recipients) <= 8 or self.sender in self.recipients:
            raise ValueError('expected 1–8 distinct synthetic recipients')
        self.clock = clock
        self.lock = threading.Lock()
        self.messages = {}
        self.last = {}
        self.closed = False
        self._counts = dict.fromkeys(('connections', 'starttls_attempts', 'tls_established', 'certificate_alerts',
                                      'mail_commands', 'data_commands', 'captured', 'capture_limit_rejected'), 0)

    def _increment(self, label):
        self._counts[label] = min(self._counts[label] + 1, 65535)

    def count_protocol(self, label):
        with self.lock:
            if not self.closed:
                self._increment(label)

    def counts(self):
        """Return fixed aggregate counters only; no SMTP envelope, payload or peer details."""
        with self.lock:
            return self._counts.copy()

    def put(self, recipient, data):
        with self.lock:
            if self.closed or recipient not in self.recipients or len(data) > MAX_MESSAGE:
                return False
            now = self.clock()
            if recipient in self.last and now - self.last[recipient] < WINDOW_SECONDS:
                self._increment('capture_limit_rejected')
                return False
            self.last[recipient] = now
            self.messages[recipient] = (now, data)
            self._increment('captured')
            return True

    def take(self, recipient):
        """Call only from the authorized fixture's own process; never print the returned bytes."""
        with self.lock:
            item = self.messages.pop(mailbox(recipient), None)
            return item[1] if item and 0 <= self.clock() - item[0] < MAX_CAPTURE_AGE else None

    def clear(self):
        with self.lock:
            self.closed = True
            self.messages.clear()
            self.last.clear()


def serve_connection(connection, tls_context, inbox):
    """One small SMTP session; failures close without logging input or TLS diagnostics."""
    active = connection
    encrypted = greeted = sender_ok = False
    recipient = None
    deadline = time.monotonic() + MAX_SESSION_SECONDS
    stream = None

    def budget():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        active.settimeout(min(remaining, 3))

    def send(response):
        budget()
        active.sendall(response + b'\r\n')

    def line():
        # Unbuffered for STARTTLS: do not swallow post-command bytes in an old stream.
        output = bytearray()
        while len(output) < MAX_LINE:
            budget()
            chunk = stream.read(1)
            if not chunk:
                raise EOFError
            output.extend(chunk)
            if chunk == b'\n':
                if not output.endswith(b'\r\n'):
                    raise ValueError
                return bytes(output[:-2])
        raise ValueError

    inbox.count_protocol('connections')
    try:
        stream = active.makefile('rb', buffering=0)
        send(b'220 synthetic.invalid ready')
        for _ in range(64):
            command = line()
            verb, _, argument = command.partition(b' ')
            verb = verb.upper()
            if verb == b'QUIT':
                send(b'221 goodbye')
                return
            if verb in (b'EHLO', b'HELO') and argument:
                greeted, sender_ok, recipient = True, False, None
                send(b'250 synthetic.invalid' if encrypted else b'250-synthetic.invalid\r\n250 STARTTLS')
            elif verb == b'STARTTLS' and greeted and not encrypted and not argument:
                inbox.count_protocol('starttls_attempts')
                send(b'220 start TLS')
                stream.close()
                budget()
                try:
                    active = tls_context.wrap_socket(active, server_side=True)
                except ssl.SSLError as exc:
                    if exc.reason in ('TLSV1_ALERT_UNKNOWN_CA', 'SSLV3_ALERT_CERTIFICATE_UNKNOWN', 'SSLV3_ALERT_BAD_CERTIFICATE'):
                        inbox.count_protocol('certificate_alerts')
                    raise
                stream = active.makefile('rb', buffering=0)
                encrypted, greeted = True, False
                inbox.count_protocol('tls_established')
            elif not encrypted:
                send(b'530 TLS required')
            elif not greeted:
                send(b'503 send greeting')
            elif verb == b'RSET' and not argument:
                sender_ok, recipient = False, None
                send(b'250 reset')
            elif verb == b'NOOP' and not argument:
                send(b'250 ok')
            elif verb == b'MAIL':
                inbox.count_protocol('mail_commands')
                sender_ok = argument.lower() == b'from:<' + inbox.sender + b'>'
                recipient = None
                send(b'250 sender accepted' if sender_ok else b'550 sender rejected')
            elif verb == b'RCPT':
                expected = re.fullmatch(rb'TO:<([^<>]+)>', argument, re.I)
                if not sender_ok or recipient is not None:
                    send(b'503 one recipient per transaction')
                elif not expected or expected[1].lower() not in inbox.recipients:
                    send(b'550 recipient rejected')
                else:
                    recipient = expected[1].lower()
                    send(b'250 recipient accepted')
            elif verb == b'DATA' and not argument:
                inbox.count_protocol('data_commands')
                if not sender_ok or recipient is None:
                    send(b'503 sender and recipient required')
                    continue
                send(b'354 end with a dot')
                data = bytearray()
                while (part := line()) != b'.':
                    if part.startswith(b'..'):
                        part = part[1:]
                    if len(data) + len(part) + 2 > MAX_MESSAGE:
                        send(b'552 message too large')
                        return
                    data.extend(part + b'\r\n')
                accepted = inbox.put(recipient, bytes(data))
                data.clear()
                sender_ok, recipient = False, None
                send(b'250 captured' if accepted else b'452 recipient limit')
            else:
                send(b'502 unsupported')
    except (OSError, ValueError, EOFError):
        pass
    finally:
        if stream is not None:
            stream.close()
        active.close()


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        serve_connection(self.request, self.server.tls_context, self.server.inbox)


class LoopbackCapture(socketserver.TCPServer):
    """Opt in within an approved lab; construction binds only IPv4 loopback.

    Caller owns approved egress controls and invokes shutdown from a different
    thread, joins serve_forever, then closes the server. Import does not bind.
    """
    def __init__(self, port, tls_context, inbox):
        if (type(port) is not int or not 1024 < port <= 65535 or port in (5432, 8080, 8443)
                or not isinstance(tls_context, ssl.SSLContext) or tls_context.protocol != ssl.PROTOCOL_TLS_SERVER):
            raise ValueError('expected an approved non-default port and server TLS context')
        if tls_context.minimum_version not in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            raise ValueError('require TLS 1.2 or newer')
        self.tls_context = tls_context
        self.inbox = inbox
        super().__init__(('127.0.0.1', port), _Handler)

    def handle_error(self, request, client_address):
        pass  # Do not persist SMTP input or exceptions from the fixture.

    def server_close(self):
        self.inbox.clear()
        super().server_close()
