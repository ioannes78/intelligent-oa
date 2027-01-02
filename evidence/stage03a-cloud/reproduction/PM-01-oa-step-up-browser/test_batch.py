import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import batch


class BatchTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.base, self.step = (root / name for name in ('base.json', 'step.json'))
        for item in (self.base, self.step):
            item.touch(mode=0o600)
            item.write_text('{}')

    def invoke(self, step=None, replies=()):
        out = io.StringIO()
        with patch('sys.argv', ['batch.py','--run-available','--base',str(self.base),'--step-up',str(step or self.step)]), \
                patch('batch.subprocess.run', side_effect=replies) as child, contextlib.redirect_stdout(out):
            status = batch.main()
        return status, json.loads(out.getvalue()), child.call_args_list

    @staticmethod
    def response(result, code):
        return subprocess.CompletedProcess([], code, json.dumps({'status': result, 'raw': 'must-not-pass-through'}).encode(), b'raw child stderr')

    def test_pass_still_leaves_two_required_scenarios_not_run(self):
        status, report, calls = self.invoke(replies=[self.response('PASS-LIMITED', 0)] * 5)
        self.assertEqual(status, 0)
        self.assertEqual(report['four_group_acceptance'], 'NOT-RUN')
        self.assertTrue(all(report['checks'][name] == 'NOT-RUN' for name in batch.PENDING))
        self.assertNotIn('must-not-pass-through', str(report))
        self.assertEqual([x.args[0][2:] for x in calls], [[mode, self.step if slot == 'step_up' else self.base] for _, mode, slot in batch.MODES])

    def test_stops_at_first_failure(self):
        status, report, calls = self.invoke(replies=[self.response('PASS-LIMITED', 0), self.response('FAIL', 1)])
        self.assertEqual((status, len(calls)), (1, 2))
        self.assertEqual(report['checks']['oa-step-up'], 'FAIL')
        self.assertEqual(report['checks']['provider-logout'], 'NOT-RUN')

    def test_rejects_same_input_and_unprivate_input(self):
        self.assertFalse(self.invoke(step=self.base)[2])
        self.step.chmod(0o644)
        status, report, calls = self.invoke()
        self.assertEqual((status, report['status'], calls), (1, 'BLOCKED', []))
