#!/usr/bin/env python3
"""Offline Chrome handoff checks; does not launch services or access the network."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
REPRO = ROOT / 'evidence/stage03a-cloud/reproduction'
STEP = REPRO / 'PM-01-oa-step-up-browser'
RECOVERY = ROOT / 'scripts/dev/stage03a-pm01-recovery-evidence.py'
POLICY = ROOT / 'qa/fixtures/stage03a_pm01_recovery_policy.json'
CONFIRMED = {'session_policy': 'EXPLICIT-REVOKE-IDP-AND-OA', 'link_lifetime_seconds': 300,
             'per_account_window_seconds': 60, 'max_messages_per_account_per_window': 1}
SCENARIOS = {
    'login-and-selection': {'source': 'PM-01-oa-step-up-browser/browser.cjs', 'runtime': 'PROBE-AVAILABLE; FIXTURE-REQUIRED'},
    'oa-step-up': {'source': 'PM-01-oa-step-up-browser/browser.cjs', 'runtime': 'PROBE-AVAILABLE; FIXTURE-REQUIRED'},
    'logout-and-revocation': {'source': 'PM-01-oa-step-up-browser/browser.cjs', 'runtime': 'NORMAL-LOGOUT-AND-BOTH-LATE-PROBES-AVAILABLE; DIRECT-REVOCATION-OPERATOR-ASSISTED; FIXTURE-REQUIRED'},
    'self-service-recovery': {'source': 'PM-01 recovery plan and evidence tool', 'runtime': 'MAIL-REALM-AND-NATIVE-REQUEST-DRIVER-AVAILABLE; LIVE-SMTP-POLICY-AND-CHROME-NOT-RUN'},
}


def run(command, seconds):
    try:
        return subprocess.run(command, cwd=ROOT, timeout=seconds, capture_output=True, text=True, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument('--recovery-inputs', type=Path, help='private, sanitized record index; only checks shape')
    mode.add_argument('--recovery-seed', action='store_true', help='emit confirmed values into an otherwise incomplete index')
    args = cli.parse_args()
    try:
        raw = POLICY.read_bytes()
        policy = json.loads(raw)
        valid_policy = (policy.get('scope') == 'SYNTHETIC_ISOLATED_QA_ONLY'
                        and policy.get('status') == 'POLICY_CONFIRMED_RUNTIME_NOT_RUN'
                        and policy.get('qa') == 'QA-IAM-01'
                        and policy.get('preserve_mfa') is True
                        and policy.get('preserve_target_replacement_and_other_accounts') is True
                        and policy.get('mail_capture_execution_authorized') is False
                        and policy.get('unknown_and_disabled_public_response') == 'SAME'
                        and policy.get('revoke_scope') == 'ONLY_SESSIONS_EXISTING_BEFORE_RESET_OF_TARGET_ACCOUNT'
                        and all(type(policy.get(k)) is type(v) and policy[k] == v for k, v in CONFIRMED.items()))
    except (OSError, ValueError, AttributeError):
        valid_policy = False
    recovery_command = [sys.executable, '-B', RECOVERY]
    checked = run(recovery_command + ['--inputs-preview'], 10)
    if args.recovery_seed:
        if not valid_policy or not checked or checked.returncode != 0:
            return 1
        index = json.loads(checked.stdout)
        index.update(CONFIRMED)
        index['recovery_policy_record_sha256'] = hashlib.sha256(raw).hexdigest()
        print(json.dumps(index, indent=2))
        return 0
    checks = {'confirmed-synthetic-recovery-policy': 'PASS' if valid_policy else 'FAIL',
              'recovery-template': 'PASS' if checked and checked.returncode == 0 else 'FAIL'}
    for source in sorted({s['source'] for s in SCENARIOS.values() if s['source'].endswith('.cjs')} | {'oidc-trial/browser.cjs', 'oidc-trial/provider-browser.cjs'}):
        checked = run(['node', '--check', REPRO / source], 10)
        checks[source + ':syntax'] = 'PASS' if checked and checked.returncode == 0 else 'FAIL'
    checked = run(['node', '--test', STEP / 'browser.test.cjs'], 20)
    checks['step-up-unit-tests'] = 'PASS' if checked and checked.returncode == 0 else 'FAIL'
    checked = run([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', STEP, '-p', 'test_batch.py'], 10)
    checks['available-browser-batch-unit-tests'] = 'PASS' if checked and checked.returncode == 0 else 'FAIL'
    checked = run([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', REPRO / 'PM-01-recovery', '-p', 'test_*.py'], 25)
    checks['recovery-capture-and-link-tests'] = 'PASS' if checked and checked.returncode == 0 else 'FAIL'
    recovery = {'review_state': 'NOT-RUN', 'policy': 'CONFIRMED' if valid_policy else 'INVALID', 'authorizes_execution': False}
    if args.recovery_inputs:
        checked = run(recovery_command + ['--inputs', args.recovery_inputs.resolve(), '--confirmed-policy'], 10)
        if checked and checked.stdout:
            recovery = json.loads(checked.stdout)
        else:
            recovery['review_state'] = 'INVALID'
    report = {
        'checks': checks,
        'offline_preflight': 'PASS' if set(checks.values()) == {'PASS'} else 'FAIL',
        'scenarios': {name: entry | {'chrome_this_snapshot': 'NOT-RUN'} for name, entry in SCENARIOS.items()},
        'target_host_sandbox': 'NOT-ATTESTED', 'target_tls_and_isolation': 'NOT-ATTESTED',
        'recovery': recovery, 'authorizes_execution': False,
    }
    print(json.dumps(report, indent=2))
    return int(report['offline_preflight'] != 'PASS' or (args.recovery_inputs is not None
               and recovery['review_state'] != 'REVIEW-REQUIRED'))


if __name__ == '__main__':
    sys.exit(main())
