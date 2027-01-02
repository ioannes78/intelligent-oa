"""Pure scope check for the disposable recovery QA fixture. No admin calls.

Inputs must come from independently authenticated IdP inventory at the test's
reset boundary, not browser fields, usernames, or IDs asserted by a test client.
The caller must establish inventory completeness and ordering with reset/login.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class OnlineSession:
    sid: str
    subject: str


def _opaque(value):
    return (isinstance(value, str) and 0 < len(value) <= 256
            and all(33 <= ord(char) <= 126 for char in value))


def _inventory(rows):
    if not isinstance(rows, (tuple, list)) or len(rows) > 64:
        raise ValueError('expected a bounded inventory of synthetic online sessions')
    result = {}
    for row in rows:
        if (type(row) is not OnlineSession or not _opaque(row.sid) or not _opaque(row.subject)
                or row.sid in result):
            raise ValueError('invalid or ambiguous synthetic online session inventory')
        result[row.sid] = row.subject
    return result


def _scope(subject, before, current):
    if not _opaque(subject):
        raise ValueError('expected the authoritative synthetic subject')
    previous = _inventory(before)
    latest = _inventory(current)
    if any(previous[sid] != latest[sid] for sid in previous.keys() & latest.keys()):
        raise ValueError('online session ownership changed between inventories')
    old = frozenset(sid for sid, owner in previous.items() if owner == subject)
    if not old:
        raise ValueError('expected at least one target session before reset')
    return old, previous, latest


def select_revocations(subject, before_reset, before_revoke):
    """Return only still-online IDs known to belong to the target before reset."""
    old, previous, latest = _scope(subject, before_reset, before_revoke)
    replacement = any(owner == subject and sid not in previous for sid, owner in latest.items())
    other = any(owner != subject and sid in previous for sid, owner in latest.items())
    if not replacement or not other:
        raise ValueError('expected live replacement and independent account controls')
    return old.intersection(latest)


def verify_unchanged_controls(subject, before_reset, before_revoke, after_revoke):
    """Require the exact pre-revoke inventory minus old target IDs after the action."""
    planned = select_revocations(subject, before_reset, before_revoke)
    latest = _inventory(before_revoke)
    observed = _inventory(after_revoke)
    if not planned or observed != {sid: owner for sid, owner in latest.items() if sid not in planned}:
        raise ValueError('revocation did not remove exactly the live old target sessions')
    return {'revoked_old_sessions': len(planned), 'replacement_and_other_sessions_preserved': True}
