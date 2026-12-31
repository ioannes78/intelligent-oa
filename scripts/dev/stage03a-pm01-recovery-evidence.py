#!/usr/bin/env python3
"""Check sanitized PM-01 self-service recovery reports offline, for human review only.

Use --preview for a blank report. For an attempted run, use EXECUTED, select the
approved session policy, enter lowercase SHA-256 digests of the private approval,
source snapshot and private evidence, and record only the observations in the
fixed inventory. Null observations mean unobserved or policy-inapplicable.
Never submit raw evidence. This tool does not verify provenance or approval.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat

SCOPE = 'pm01-keycloak-self-service-synthetic-loopback-https'
QA = 'QA-IAM-01'
LIMIT = 16 * 1024
MAX_INT = 2**31 - 1
SHA256 = re.compile(r'[0-9a-f]{64}')
DIGESTS = ('approval_sha256', 'source_sha256', 'evidence_sha256')

# Values below are the expected observations, not defaults in the report template.
COMMON = {
    'isolated_synthetic_realm': True,
    'capture_ipv4_loopback_only': True,
    'capture_memory_only': True,
    'capture_synthetic_recipients_only': True,
    'capture_no_delivery_forwarding_or_web_ui': True,
    'trusted_tls_to_capture': True,
    'other_egress_blocked': True,
    'host_and_existing_egress_controls_unchanged': True,
    'fixed_https_realm_issuer_and_callback': True,
    'native_forgot_password_flow': True,
    'sensitive_material_not_logged_or_retained': True,
    'active_captured_messages': 1,
    'unknown_usable_links': 0,
    'disabled_usable_links': 0,
    'same_public_response': True,
    'request_window_seconds': range(1, MAX_INT + 1),
    'repeat_limit_enforced': True,
    'valid_link_changed_credentials': True,
    'old_password_rejected': True,
    'new_password_works_in_clean_session': True,
    'reused_link_changed_credentials': False,
    'independent_expired_link_changed_credentials': False,
    'existing_mfa_still_required_and_usable': True,
    'old_token_active_before_reset': True,
    'same_unexpired_old_token_used': True,
    'old_token_active_after_reset_before_any_revoke': True,
    'other_account_still_active': True,
    'audit_request_and_update_correlated': True,
    'audit_expected_events_and_scope_only': True,
    'cleanup_capture_listener_closed': True,
    'cleanup_capture_memory_released': True,
    'cleanup_temporary_files_removed_or_absent': True,
    'cleanup_realm_removed': True,
    'cleanup_tls_material_removed': True,
    'cleanup_credentials_destroyed': True,
}
REVOKE = {
    'old_token_active_after_explicit_revoke': False,
    'replacement_session_still_active': True,
    'audit_explicit_revoke_correlated': True,
}
OA = {
    'oa_original_unexpired_cookie_and_session_marker_used': True,
    'oa_local_logout_used': False,
    'oa_protected_request_denied_after_idp_revoke': True,
}
POLICIES = {
    'DEFAULT-RETAINED': COMMON,
    'EXPLICIT-REVOKE-IDP': COMMON | REVOKE,
    'EXPLICIT-REVOKE-IDP-AND-OA': COMMON | REVOKE | OA,
}


def template():
    return {'schema': 1, 'qa': QA, 'scope': SCOPE, 'state': 'NOT-RUN',
            'session_policy': None, **dict.fromkeys(DIGESTS),
            'observations': dict.fromkeys(COMMON | REVOKE | OA)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, 'duplicate JSON property')
        obj[key] = value
    return obj


def reject_number(_):
    raise ValueError('only JSON integers are allowed')


def load(path):
    # Nonblocking open keeps accidental FIFOs from stalling the checker.
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as file:
        require(stat.S_ISREG(os.fstat(file.fileno()).st_mode), 'report must be a regular file')
        raw = file.read(LIMIT + 1)
    require(len(raw) <= LIMIT, 'report exceeds size limit')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs,
                          parse_constant=reject_number, parse_float=reject_number)
    except (RecursionError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError('invalid report JSON') from exc


def exact_keys(value, expected):
    return isinstance(value, dict) and value.keys() == expected.keys()


def summary(state, *, failed=(), missing=()):
    return {'qa': QA, 'scope': SCOPE, 'review_state': state,
            'failed_checks': list(failed), 'missing_checks': list(missing),
            'limitation': 'Evidence consistency only; not provenance, approval, or product acceptance.'}


def check(report):
    blank = template()
    require(exact_keys(report, blank) and type(report['schema']) is int and report['schema'] == 1
            and report['qa'] == QA and report['scope'] == SCOPE, 'invalid report envelope')
    observations = report['observations']
    require(exact_keys(observations, blank['observations']), 'invalid observation inventory')
    if report['state'] == 'NOT-RUN':
        require(report == blank, 'NOT-RUN cannot claim policy, metadata, or observations')
        return summary('NOT-RUN')
    require(report['state'] == 'EXECUTED', 'unknown report state')
    policy = report['session_policy']
    require(isinstance(policy, str) and policy in POLICIES, 'unknown or missing session policy')
    require(all(isinstance(report[key], str) and SHA256.fullmatch(report[key]) for key in DIGESTS),
            'executed report requires three SHA-256 digests')
    require(any(value is not None for value in observations.values()), 'EXECUTED requires an observation')

    expected = POLICIES[policy]
    failed, missing = [], []
    for name, value in observations.items():
        if name not in expected:
            require(value is None, f'observation out of policy scope: {name}')
        elif value is None:
            missing.append(name)
        else:
            want = expected[name]
            if type(want) is bool:
                require(type(value) is bool, f'observation must be boolean: {name}')
                matches = value is want
            else:
                require(type(value) is int and 0 <= value <= MAX_INT, f'invalid observation integer: {name}')
                matches = value in want if isinstance(want, range) else value == want
            if not matches:
                failed.append(name)
    state = 'FAIL-REPORTED' if failed else 'INCOMPLETE' if missing else 'REVIEW-REQUIRED'
    return summary(state, failed=sorted(failed), missing=sorted(missing))


class Cli(argparse.ArgumentParser):
    def error(self, _):
        self.exit(2, 'Invalid arguments; use --help.\n')


def main():
    cli = Cli(description=__doc__.split('\n\n', 1)[0], allow_abbrev=False)
    cli.add_argument('--preview', action='store_true', help='emit a blank NOT-RUN JSON report')
    cli.add_argument('report', nargs='?', type=Path, help='sanitized local JSON; omit to report NOT-RUN')
    args = cli.parse_args()
    if args.preview and args.report is not None:
        cli.error('select either preview or one report')
    try:
        result = template() if args.preview else check(load(args.report) if args.report is not None else template())
    except (OSError, ValueError):
        cli.exit(1, 'Evidence input rejected; check the sanitized report envelope, policy, and observations.\n')
    print(json.dumps(result, indent=2))
    return int(result.get('review_state') in ('FAIL-REPORTED', 'INCOMPLETE'))


if __name__ == '__main__':
    raise SystemExit(main())
