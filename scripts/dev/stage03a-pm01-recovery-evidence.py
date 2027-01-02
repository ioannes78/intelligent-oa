#!/usr/bin/env python3
"""Check sanitized PM-01 self-service recovery inputs and evidence offline.

Use --inputs-preview for a blank pre-run index and --inputs to check a filled
index for human review. Use --preview for a blank post-run report. For an
attempted run, use EXECUTED, the approved session policy, lowercase SHA-256
record digests and the fixed observation inventory. Null observations mean
unobserved or policy-inapplicable. Never submit raw records or evidence.
"""
import argparse
import hashlib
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

# These index private records, not assertions that approvals or checks exist.
INPUT_RECORDS = (
    'capture_scope_record_sha256',
    'independent_network_boundary_review_sha256',
    'recovery_policy_record_sha256',
    'audit_and_cleanup_plan_sha256',
)
INPUT_LIMITS = ('link_lifetime_seconds', 'per_account_window_seconds', 'max_messages_per_account_per_window')

# Values below are the expected observations, not defaults in the report template.
COMMON = {
    'isolated_synthetic_realm': True,
    'capture_ipv4_loopback_only': True,
    'capture_memory_only': True,
    'capture_synthetic_recipients_only': True,
    'capture_no_delivery_forwarding_or_web_ui': True,
    'trusted_tls_to_capture': True,
    'untrusted_smtp_ca_rejected': True,
    'wrong_smtp_certificate_name_rejected': True,
    'other_egress_blocked': True,
    'host_and_existing_egress_controls_unchanged': True,
    'fixed_https_realm_issuer_and_callback': True,
    'native_forgot_password_flow': True,
    'sensitive_material_not_logged_or_retained': True,
    'active_captured_messages': 1,
    'unknown_usable_links': 0,
    'disabled_usable_links': 0,
    'same_public_response': True,
    'effective_link_lifetime_seconds': 300,
    'request_window_seconds': 60,
    'target_smtp_mail_commands_in_window': 1,
    'capture_limit_rejections_in_window': 0,
    'repeat_limit_enforced': True,
    'valid_link_changed_credentials': True,
    'old_password_rejected': True,
    'new_password_works_in_clean_session': True,
    'reused_link_changed_credentials': False,
    'independent_expired_link_changed_credentials': False,
    'existing_mfa_still_required_and_usable': True,
    'old_token_active_before_reset': True,
    'same_unexpired_old_token_used': True,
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
    'DEFAULT-RETAINED': COMMON | {'old_token_active_after_reset_before_any_revoke': True},
    'EXPLICIT-REVOKE-IDP': COMMON | REVOKE,
    'EXPLICIT-REVOKE-IDP-AND-OA': COMMON | REVOKE | OA,
}


def template():
    return {'schema': 1, 'qa': QA, 'scope': SCOPE, 'state': 'NOT-RUN',
            'session_policy': None, **dict.fromkeys(DIGESTS),
            'observations': dict.fromkeys(POLICIES['DEFAULT-RETAINED'] | REVOKE | OA)}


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


def inputs_template():
    return {'schema': 1, 'qa': QA, 'scope': SCOPE, 'kind': 'PRE-RUN-INPUTS',
            'session_policy': None, **dict.fromkeys(INPUT_RECORDS + INPUT_LIMITS)}


def enforce_confirmed_policy(index):
    policy_file = Path(__file__).resolve().parents[2] / 'qa/fixtures/stage03a_pm01_recovery_policy.json'
    content = policy_file.read_bytes()
    approved = json.loads(content)
    for key in ('session_policy', *INPUT_LIMITS):
        require(index[key] is None or (type(index[key]) is type(approved[key]) and index[key] == approved[key]),
                'input does not match the confirmed recovery policy')
    digest = index['recovery_policy_record_sha256']
    require(digest is None or digest == hashlib.sha256(content).hexdigest(),
            'input does not match the confirmed recovery policy')


def check_inputs(index, *, confirmed=False):
    blank = inputs_template()
    require(exact_keys(index, blank) and type(index['schema']) is int and index['schema'] == 1
            and all(index[key] == blank[key] for key in ('qa', 'scope', 'kind')), 'invalid input index envelope')
    policy = index['session_policy']
    require(policy is None or (isinstance(policy, str) and policy in POLICIES), 'unknown session policy')
    for key in INPUT_RECORDS:
        value = index[key]
        require(value is None or (isinstance(value, str) and SHA256.fullmatch(value)), 'expected SHA-256 or null')
    for key in INPUT_LIMITS:
        value = index[key]
        require(value is None or (type(value) is int and 1 <= value <= MAX_INT), 'expected positive integer or null')
    if confirmed:
        enforce_confirmed_policy(index)
    missing = [key for key in blank if index[key] is None]
    state = 'NOT-RUN' if index == blank else 'INCOMPLETE' if missing else 'REVIEW-REQUIRED'
    return {
        'qa': QA, 'scope': SCOPE, 'kind': blank['kind'], 'review_state': state,
        'missing_inputs': missing, 'authorizes_execution': False,
        'limitation': 'Input index only; not approval, isolation verification, or run evidence.',
    }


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
                matches = value == want
            if not matches:
                failed.append(name)
    state = 'FAIL-REPORTED' if failed else 'INCOMPLETE' if missing else 'REVIEW-REQUIRED'
    return summary(state, failed=sorted(failed), missing=sorted(missing))


class Cli(argparse.ArgumentParser):
    def error(self, _):
        self.exit(2, 'Invalid arguments; use --help.\n')


def main():
    cli = Cli(description=__doc__.split('\n\n', 1)[0], allow_abbrev=False, epilog=(
        'Pre-run private records cover the synthetic capture/TLS scope, independently reviewed target-only '
        'egress with existing controls intact, recovery owner/subjects/limits/uniform response/MFA/session '
        'policy, and audit reviewer/redaction/cleanup. Use digests, not record contents. '
        'No mode authorizes execution or verifies these records.'))
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--inputs-preview', action='store_true', help='emit a blank pre-run input index')
    mode.add_argument('--inputs', type=Path, help='check a sanitized pre-run index for human review')
    mode.add_argument('--preview', action='store_true', help='emit a blank post-run NOT-RUN JSON report')
    cli.add_argument('report', nargs='?', type=Path, help='sanitized post-run JSON; omit to report NOT-RUN')
    cli.add_argument('--confirmed-policy', action='store_true', help='bind --inputs to the confirmed synthetic policy and digest')
    args = cli.parse_args()
    if args.confirmed_policy and args.inputs is None:
        cli.error('confirmed-policy requires inputs')
    if args.report is not None and (args.preview or args.inputs_preview or args.inputs is not None):
        cli.error('select exactly one mode')
    try:
        if args.inputs_preview:
            result = inputs_template()
        elif args.inputs is not None:
            result = check_inputs(load(args.inputs), confirmed=args.confirmed_policy)
        else:
            result = template() if args.preview else check(load(args.report) if args.report is not None else template())
    except (OSError, ValueError):
        diagnostic = ('Pre-run input rejected; check the sanitized input index and policy.\n'
                      if args.inputs is not None else
                      'Evidence input rejected; check the sanitized report envelope, policy, and observations.\n')
        cli.exit(1, diagnostic)
    print(json.dumps(result, indent=2))
    return int(result.get('review_state') in ('FAIL-REPORTED', 'INCOMPLETE')
               or (args.inputs is not None and result['review_state'] == 'NOT-RUN'))


if __name__ == '__main__':
    raise SystemExit(main())
