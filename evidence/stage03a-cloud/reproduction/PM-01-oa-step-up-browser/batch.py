#!/usr/bin/env python3
"""Run only the five available browser probes against already-approved disposable services."""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

ENTRY = Path(__file__).resolve().with_name('browser.cjs')
MODES = (('login-selection', '--login-selection', 'base'),
         ('oa-step-up', '--run', 'step_up'),
         ('provider-logout', '--provider-logout', 'base'),
         ('late-oa-return', '--late-oa-return', 'base'),
         ('late-idp-confirmation', '--late-idp-confirmation', 'base'))
PENDING = ('direct-idp-revocation', 'self-service-recovery')


def private(path):
    try:
        info = path.lstat()
        return (path.is_absolute() and stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 4096)
    except OSError:
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--run-available', action='store_true', required=True, help='explicit opt-in; never starts the services')
    parser.add_argument('--base', type=Path, required=True, help='absolute 0600 settings for ordinary login, selection and logout')
    parser.add_argument('--step-up', type=Path, required=True, help='absolute 0600 settings for the distinct MFA-enforced configuration')
    args = parser.parse_args()
    statuses = {name: 'NOT-RUN' for name, _, _ in MODES} | dict.fromkeys(PENDING, 'NOT-RUN')
    try:
        inputs_ok = all(private(p) for p in (args.base, args.step_up)) and not args.base.samefile(args.step_up)
    except OSError:
        inputs_ok = False
    if not inputs_ok:
        print(json.dumps({'status': 'BLOCKED', 'reason': 'two distinct private settings required', 'checks': statuses}))
        return 1
    for name, mode, slot in MODES:
        # The child owns Chrome/profile cleanup. No force-kill timeout at this layer:
        # browser startup, actions and requests have explicit internal time bounds.
        # Never forward raw child output or stderr; only keep fixed status enums.
        try:
            process = subprocess.run(['node', ENTRY, mode, getattr(args, slot)], stdin=subprocess.DEVNULL,
                                     capture_output=True, check=False)
            output = json.loads(process.stdout) if len(process.stdout) <= 16384 else None
            status = output.get('status') if isinstance(output, dict) else None
            statuses[name] = ('PASS-LIMITED' if status == 'PASS-LIMITED' and process.returncode == 0
                              else 'BLOCKED' if status == 'BLOCKED' and process.returncode == 1 else 'FAIL')
        except (OSError, ValueError):
            statuses[name] = 'FAIL'
        if statuses[name] != 'PASS-LIMITED':
            break
    ok = all(statuses[name] == 'PASS-LIMITED' for name, _, _ in MODES)
    print(json.dumps({'status': 'AVAILABLE-SUBSET-PASS' if ok else 'AVAILABLE-SUBSET-INCOMPLETE',
                      'checks': statuses, 'four_group_acceptance': 'NOT-RUN'}, indent=2))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
