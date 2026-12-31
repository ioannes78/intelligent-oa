"""Keep the final two acceptance batches traceable; this never runs a scenario."""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
PLAN = ROOT / 'qa/fixtures/stage03a-acceptance-batches.json'
MATRIX = ROOT / 'docs/stage03/03a-qa-evidence.md'
RUNBOOK = ROOT / 'docs/stage03/03a-final-acceptance.md'


class Stage03aAcceptanceBatchesTest(unittest.TestCase):
    def test_two_batches_cover_the_real_matrix_and_grant_no_runtime_approval(self):
        plan = json.loads(PLAN.read_text(encoding='utf-8'))
        self.assertEqual({'schema', 'state', 'batches'}, set(plan))
        self.assertEqual(1, plan['schema'])
        self.assertEqual('PLAN-ONLY', plan['state'])
        matrix = dict(re.findall(r'^\| (QA-[A-Z]+-\d{2}) \|.*\| ([A-Z-]+) \|$', MATRIX.read_text(encoding='utf-8'), re.M))
        self.assertEqual(22, len(matrix))
        identity, business = plan['batches']
        self.assertEqual('identity', identity['id'])
        self.assertEqual('business', business['id'])
        self.assertEqual(['identity-inputs', 'identity-configuration', 'isolated-runtime'], identity['requires'])
        self.assertEqual(['isolated-runtime', 'governed-authorization', 'least-privilege-runtime'], business['requires'])
        seen = set()
        for batch in (identity, business):
            self.assertEqual({'id', 'requires', 'lanes'}, set(batch))
            self.assertEqual(len(batch['lanes']), len({s['id'] for s in batch['lanes']}))
            for lane in batch['lanes']:
                self.assertEqual({'id', 'qa'}, set(lane))
                self.assertTrue(lane['qa'])
                self.assertEqual(len(set(lane['qa'])), len(lane['qa']))
                seen.update(lane['qa'])
        self.assertEqual(set(matrix), seen)
        identity_cases = {q for lane in identity['lanes'] for q in lane['qa']}
        business_cases = {q for lane in business['lanes'] for q in lane['qa']}
        self.assertTrue({'QA-ORG-01', 'QA-IAM-03', 'QA-IAM-06', 'QA-SEC-04', 'QA-SEC-06'} <= identity_cases & business_cases)
        self.assertNotIn('QA-SEC-05', identity_cases)
        self.assertIn('QA-SEC-05', business_cases)

    def test_all_planning_gates_and_lanes_are_documented(self):
        book = RUNBOOK.read_text(encoding='utf-8')
        plan = json.loads(PLAN.read_text(encoding='utf-8'))
        for batch in plan['batches']:
            for key in [*batch['requires'], *(lane['id'] for lane in batch['lanes'])]:
                self.assertIn(f'`{key}`', book)
