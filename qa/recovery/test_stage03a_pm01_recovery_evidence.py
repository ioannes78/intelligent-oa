"""Fictional summaries test the offline checker, not recovery or product QA."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/dev/stage03a-pm01-recovery-evidence.py'
SPEC = importlib.util.spec_from_file_location('pm01_recovery_evidence', SCRIPT)
EVIDENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVIDENCE)


def submitted(policy='DEFAULT-RETAINED'):
    report = EVIDENCE.template()
    report.update(state='EXECUTED', session_policy=policy, approval_sha256='1' * 64,
                  source_sha256='2' * 64, evidence_sha256='3' * 64)
    report['observations'].update(
        isolated_synthetic_realm=True, capture_ipv4_loopback_only=True, capture_memory_only=True,
        capture_synthetic_recipients_only=True, capture_no_delivery_forwarding_or_web_ui=True,
        trusted_tls_to_capture=True, untrusted_smtp_ca_rejected=True,
        wrong_smtp_certificate_name_rejected=True, other_egress_blocked=True,
        host_and_existing_egress_controls_unchanged=True, fixed_https_realm_issuer_and_callback=True,
        native_forgot_password_flow=True, sensitive_material_not_logged_or_retained=True,
        active_captured_messages=1, unknown_usable_links=0, disabled_usable_links=0,
        same_public_response=True, effective_link_lifetime_seconds=300, request_window_seconds=60,
        target_smtp_mail_commands_in_window=1, capture_limit_rejections_in_window=0, repeat_limit_enforced=True,
        valid_link_changed_credentials=True, old_password_rejected=True,
        new_password_works_in_clean_session=True, reused_link_changed_credentials=False,
        independent_expired_link_changed_credentials=False, existing_mfa_still_required_and_usable=True,
        old_token_active_before_reset=True, same_unexpired_old_token_used=True,
        other_account_still_active=True,
        audit_request_and_update_correlated=True, audit_expected_events_and_scope_only=True,
        cleanup_capture_listener_closed=True, cleanup_capture_memory_released=True,
        cleanup_temporary_files_removed_or_absent=True, cleanup_realm_removed=True,
        cleanup_tls_material_removed=True, cleanup_credentials_destroyed=True,
    )
    if policy == 'DEFAULT-RETAINED':
        report['observations']['old_token_active_after_reset_before_any_revoke'] = True
    else:
        report['observations'].update(old_token_active_after_explicit_revoke=False,
                                      replacement_session_still_active=True, audit_explicit_revoke_correlated=True)
    if policy == 'EXPLICIT-REVOKE-IDP-AND-OA':
        report['observations'].update(oa_original_unexpired_cookie_and_session_marker_used=True,
                                      oa_local_logout_used=False, oa_protected_request_denied_after_idp_revoke=True)
    return report


def run(*args):
    return subprocess.run([sys.executable, '-B', str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True, check=False, timeout=5)


class RecoveryInputIndexTest(unittest.TestCase):
    def test_confirmed_mode_refuses_wrong_limits_or_policy_digest(self):
        from hashlib import sha256
        raw = (ROOT / 'qa/fixtures/stage03a_pm01_recovery_policy.json').read_bytes()
        approved = json.loads(raw)
        fields = ('session_policy', *EVIDENCE.INPUT_LIMITS)
        index = EVIDENCE.inputs_template() | {key: approved[key] for key in fields}
        index.update({key: '4' * 64 for key in EVIDENCE.INPUT_RECORDS})
        index['recovery_policy_record_sha256'] = sha256(raw).hexdigest()
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'index.json'
            path.write_text(json.dumps(index), encoding='utf-8')
            result = run('--inputs', path, '--confirmed-policy')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(json.loads(result.stdout)['authorizes_execution'])
            for change in ({'session_policy': 'DEFAULT-RETAINED'}, {'link_lifetime_seconds': 301},
                           {'per_account_window_seconds': 59}, {'max_messages_per_account_per_window': 2},
                           {'recovery_policy_record_sha256': '0' * 64}):
                path.write_text(json.dumps(index | change), encoding='utf-8')
                rejected = run('--inputs', path, '--confirmed-policy')
                self.assertEqual((rejected.returncode, rejected.stdout), (1, ''))
                self.assertIn('Pre-run input rejected', rejected.stderr)

    def test_blank_pre_run_index_is_unapproved_and_not_a_run_report(self):
        preview = run('--inputs-preview')
        self.assertEqual(0, preview.returncode, preview.stderr)
        blank = json.loads(preview.stdout)
        self.assertEqual('PRE-RUN-INPUTS', blank['kind'])
        self.assertNotIn('observations', blank)
        self.assertIsNone(blank['session_policy'])
        self.assertTrue(all(blank[field] is None for field in EVIDENCE.INPUT_RECORDS + EVIDENCE.INPUT_LIMITS))
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'index.json'
            path.write_text(preview.stdout, encoding='utf-8')
            status = run('--inputs', path)
            self.assertEqual(1, status.returncode, status.stderr)
            result = json.loads(status.stdout)
            self.assertEqual('NOT-RUN', result['review_state'])
            self.assertFalse(result['authorizes_execution'])
            self.assertEqual({'session_policy', *EVIDENCE.INPUT_RECORDS, *EVIDENCE.INPUT_LIMITS},
                             set(result['missing_inputs']))
            self.assertNotEqual(0, run(path).returncode)
            self.assertNotEqual(0, run('--inputs', path, '--inputs-preview').returncode)
            self.assertNotEqual(0, run('--inputs', path, path).returncode)
            path.write_text(run('--preview').stdout, encoding='utf-8')
            self.assertNotEqual(0, run('--inputs', path).returncode)

    def test_only_complete_policy_index_can_request_human_review(self):
        index = EVIDENCE.inputs_template()
        index.update(capture_scope_record_sha256='4' * 64, independent_network_boundary_review_sha256='5' * 64,
                     recovery_policy_record_sha256='6' * 64, audit_and_cleanup_plan_sha256='7' * 64,
                     link_lifetime_seconds=300, per_account_window_seconds=60,
                     max_messages_per_account_per_window=1)
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'index.json'

            def review(report):
                path.write_text(json.dumps(report), encoding='utf-8')
                run_result = run('--inputs', path)
                self.assertEqual('', run_result.stderr)
                return run_result, json.loads(run_result.stdout)

            for policy in EVIDENCE.POLICIES:
                with self.subTest(policy=policy):
                    index['session_policy'] = policy
                    run_result, result = review(index)
                    self.assertEqual(0, run_result.returncode)
                    self.assertEqual('REVIEW-REQUIRED', result['review_state'])
                    self.assertFalse(result['authorizes_execution'])
                    self.assertEqual([], result['missing_inputs'])
                    self.assertNotIn(policy, run_result.stdout)
                    self.assertNotIn('4' * 64, run_result.stdout)
            for field in ('session_policy', *EVIDENCE.INPUT_RECORDS, *EVIDENCE.INPUT_LIMITS):
                with self.subTest(field=field):
                    run_result, result = review(index | {field: None})
                    self.assertEqual(1, run_result.returncode)
                    self.assertEqual('INCOMPLETE', result['review_state'])
                    self.assertFalse(result['authorizes_execution'])
                    self.assertEqual([field], result['missing_inputs'])

    def test_rejects_unsafe_fields_and_invalid_values_without_echo(self):
        blank = EVIDENCE.inputs_template()
        variations = (
            {'schema': True}, {'scope': 'admin-assisted-recovery'}, {'kind': 'EXECUTED'},
            {'session_policy': ['DEFAULT-RETAINED']}, {'session_policy': 'marker-never-print'},
            {'independent_network_boundary_review_sha256': True},
            {'capture_scope_record_sha256': 'F' * 64}, {'link_lifetime_seconds': True},
            {'per_account_window_seconds': 0}, {'max_messages_per_account_per_window': 2**31},
            {'smtp_credentials': 'marker-never-print'},
        )
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'marker-never-print.json'
            invalid = [json.dumps(blank | change) for change in variations]
            incomplete_schema = blank.copy()
            del incomplete_schema['capture_scope_record_sha256']
            invalid.append(json.dumps(incomplete_schema))
            invalid.append(json.dumps(blank)[:-1] + ',"session_policy":"marker-never-print"}')
            for raw in invalid:
                with self.subTest(raw=raw):
                    path.write_text(raw, encoding='utf-8')
                    result = run('--inputs', path)
                    self.assertEqual(1, result.returncode)
                    self.assertEqual('', result.stdout)
                    self.assertIn('Pre-run input rejected', result.stderr)
                    self.assertNotIn('marker-never-print', result.stderr)


class RecoveryEvidenceTest(unittest.TestCase):
    def test_preview_and_not_run_are_distinct_from_review(self):
        preview = run('--preview')
        self.assertEqual(0, preview.returncode, preview.stderr)
        self.assertEqual('', preview.stderr)
        blank = json.loads(preview.stdout)
        self.assertEqual('NOT-RUN', blank['state'])
        self.assertNotIn('review_state', blank)
        self.assertTrue(all(value is None for value in blank['observations'].values()))
        status = run()
        self.assertEqual(0, status.returncode, status.stderr)
        self.assertEqual('NOT-RUN', json.loads(status.stdout)['review_state'])
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'preview.json'
            path.write_text(preview.stdout, encoding='utf-8')
            self.assertEqual(status.stdout, run(path).stdout)
            self.assertNotEqual(0, run('--preview', path).returncode)

    def test_complete_observations_for_each_policy_only_request_review(self):
        for policy in ('DEFAULT-RETAINED', 'EXPLICIT-REVOKE-IDP', 'EXPLICIT-REVOKE-IDP-AND-OA'):
            with self.subTest(policy=policy):
                result = EVIDENCE.check(submitted(policy))
                self.assertEqual('QA-IAM-01', result['qa'])
                self.assertEqual('REVIEW-REQUIRED', result['review_state'])
                self.assertEqual([], result['failed_checks'])
                self.assertEqual([], result['missing_checks'])
                self.assertNotIn('PASS', json.dumps(result))
                self.assertNotIn('sha256', json.dumps(result))

    def test_observed_mismatch_is_not_masked_by_missing_cleanup(self):
        for name, bad in (
            ('trusted_tls_to_capture', False),
            ('other_egress_blocked', False),
            ('host_and_existing_egress_controls_unchanged', False),
            ('fixed_https_realm_issuer_and_callback', False),
            ('native_forgot_password_flow', False),
            ('sensitive_material_not_logged_or_retained', False),
            ('active_captured_messages', 2),
            ('unknown_usable_links', 1),
            ('disabled_usable_links', 1),
            ('same_public_response', False),
            ('request_window_seconds', 0),
            ('request_window_seconds', 59),
            ('effective_link_lifetime_seconds', 301),
            ('target_smtp_mail_commands_in_window', 2),
            ('capture_limit_rejections_in_window', 1),
            ('untrusted_smtp_ca_rejected', False),
            ('wrong_smtp_certificate_name_rejected', False),
            ('repeat_limit_enforced', False),
            ('valid_link_changed_credentials', False),
            ('old_password_rejected', False),
            ('new_password_works_in_clean_session', False),
            ('reused_link_changed_credentials', True),
            ('independent_expired_link_changed_credentials', True),
            ('existing_mfa_still_required_and_usable', False),
            ('same_unexpired_old_token_used', False),
            ('old_token_active_after_reset_before_any_revoke', False),
            ('old_token_active_after_explicit_revoke', True),
            ('replacement_session_still_active', False),
            ('other_account_still_active', False),
            ('oa_original_unexpired_cookie_and_session_marker_used', False),
            ('oa_local_logout_used', True),
            ('oa_protected_request_denied_after_idp_revoke', False),
            ('audit_request_and_update_correlated', False),
            ('audit_explicit_revoke_correlated', False),
        ):
            with self.subTest(observation=name):
                policy = 'DEFAULT-RETAINED' if name == 'old_token_active_after_reset_before_any_revoke' else 'EXPLICIT-REVOKE-IDP-AND-OA'
                report = submitted(policy)
                report['observations'].update({name: bad, 'cleanup_tls_material_removed': None})
                result = EVIDENCE.check(report)
                self.assertEqual('FAIL-REPORTED', result['review_state'])
                self.assertEqual([name], result['failed_checks'])
                self.assertEqual(['cleanup_tls_material_removed'], result['missing_checks'])

    def test_each_cleanup_check_is_mandatory_and_cannot_claim_failure_as_review(self):
        for name in ('cleanup_capture_listener_closed', 'cleanup_capture_memory_released',
                     'cleanup_temporary_files_removed_or_absent', 'cleanup_realm_removed',
                     'cleanup_tls_material_removed', 'cleanup_credentials_destroyed'):
            for observation, status, field in ((None, 'INCOMPLETE', 'missing_checks'),
                                                (False, 'FAIL-REPORTED', 'failed_checks')):
                with self.subTest(name=name, observation=observation):
                    report = submitted()
                    report['observations'][name] = observation
                    result = EVIDENCE.check(report)
                    self.assertEqual(status, result['review_state'])
                    self.assertEqual([name], result[field])

    def test_policy_cannot_claim_an_out_of_scope_result_or_skip_revoke(self):
        report = submitted()
        report['observations']['old_token_active_after_explicit_revoke'] = False
        with self.assertRaises(ValueError):
            EVIDENCE.check(report)
        report = submitted('EXPLICIT-REVOKE-IDP')
        report['observations']['oa_protected_request_denied_after_idp_revoke'] = True
        with self.assertRaises(ValueError):
            EVIDENCE.check(report)
        report = submitted('EXPLICIT-REVOKE-IDP-AND-OA')
        report['observations']['old_token_active_after_explicit_revoke'] = None
        self.assertEqual('INCOMPLETE', EVIDENCE.check(report)['review_state'])

    def test_rejects_unreviewed_envelopes_fields_and_untyped_values(self):
        edits = (
            lambda r: r.update(schema=True),
            lambda r: r.update(scope='admin-assisted-recovery'),
            lambda r: r.update(qa='QA-IAM-02'),
            lambda r: r.update(state='NOT-RUN'),
            lambda r: r.update(state='REVIEW-REQUIRED'),
            lambda r: r.update(session_policy='AUTOMATIC'),
            lambda r: r.update(session_policy=['DEFAULT-RETAINED']),
            lambda r: r.update(approval_sha256=None),
            lambda r: r.update(source_sha256='F' * 64),
            lambda r: r.update(evidence_sha256='not-a-digest'),
            lambda r: r.update(unreviewed_field='unreviewed-value'),
            lambda r: r['observations'].pop('cleanup_credentials_destroyed'),
            lambda r: r['observations'].update(extra_check=True),
            lambda r: r['observations'].update(active_captured_messages=True),
            lambda r: r['observations'].update(active_captured_messages=-1),
            lambda r: r['observations'].update(request_window_seconds=2**31),
            lambda r: r['observations'].update(old_password_rejected=1),
            lambda r: r['observations'].update(old_password_rejected='unreviewed-value'),
            lambda r: r.update(observations=EVIDENCE.template()['observations']),
        )
        for i, change in enumerate(edits):
            with self.subTest(change=i):
                report = submitted()
                change(report)
                with self.assertRaises(ValueError):
                    EVIDENCE.check(report)
        blank = EVIDENCE.template()
        blank['observations']['cleanup_credentials_destroyed'] = False
        with self.assertRaises(ValueError):
            EVIDENCE.check(blank)

    def test_cli_nonzero_for_incomplete_or_contradictory_report(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'report.json'
            for value, state, code in ((True, 'REVIEW-REQUIRED', 0),
                                       (None, 'INCOMPLETE', 1), (False, 'FAIL-REPORTED', 1)):
                with self.subTest(state=state):
                    report = submitted()
                    report['observations']['cleanup_capture_listener_closed'] = value
                    path.write_text(json.dumps(report), encoding='utf-8')
                    result = run(path)
                    self.assertEqual(code, result.returncode)
                    self.assertEqual('', result.stderr)
                    self.assertEqual(state, json.loads(result.stdout)['review_state'])

    def test_cli_rejects_bad_json_without_reflecting_input(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'marker-never-print.json'
            for raw in (b'{"state":null,"state":"marker-never-print"}',
                        b'{"observations":{"check":true,"check":false}}',
                        b'{"schema":NaN}', b'{"schema":1.0}', b'{"schema":1e1}',
                        b'[', b'\xff', b'[' * 2000 + b']' * 2000, b' ' * (EVIDENCE.LIMIT + 1)):
                with self.subTest(length=len(raw)):
                    path.write_bytes(raw)
                    result = run(path)
                    self.assertEqual(1, result.returncode)
                    self.assertEqual('', result.stdout)
                    self.assertIn('Evidence input rejected', result.stderr)
                    self.assertNotIn('marker-never-print', result.stderr)
            argument_error = run('--marker-never-print')
            self.assertNotEqual(0, argument_error.returncode)
            self.assertNotIn('marker-never-print', argument_error.stderr)

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires POSIX FIFO support')
    def test_cli_rejects_named_pipe_without_waiting_for_a_writer(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'not-a-regular-file'
            os.mkfifo(path)
            result = run(path)
            self.assertEqual(1, result.returncode)
            self.assertEqual('', result.stdout)
            self.assertIn('Evidence input rejected', result.stderr)
