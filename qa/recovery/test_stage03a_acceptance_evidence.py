"""Test reporting only; PASS inputs below are intentionally fictional."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('acceptance_evidence', ROOT / 'scripts/dev/stage03a-acceptance-evidence.py')
EVIDENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVIDENCE)
BATCHES = EVIDENCE.load(EVIDENCE.PLAN)['batches']


def submitted(index):
    report = EVIDENCE.template(BATCHES[index])
    report.update(source_sha256='1' * 64, runtime_ref='synthetic-test-01')
    for case in report['cases']:
        case.update(result='PASS', evidence={'ref': 'example-report-01', 'sha256': '2' * 64})
    return report


class EvidenceTest(unittest.TestCase):
    def test_absent_reports_and_unexecuted_template_never_create_progress(self):
        self.assertEqual({'NOT-RUN': 22, 'INCOMPLETE': 0, 'FAIL-REPORTED': 0, 'REVIEW-REQUIRED': 0},
                         EVIDENCE.reconcile(BATCHES, [])['counts'])
        self.assertEqual(22, EVIDENCE.reconcile(BATCHES, [EVIDENCE.template(BATCHES[0])])['counts']['NOT-RUN'])

    def test_partial_overlap_stays_incomplete_and_failure_is_not_masked(self):
        first = submitted(0)
        first['cases'] = [case for case in first['cases'] if case['qa'] == 'QA-ORG-01']
        actual = EVIDENCE.reconcile(BATCHES, [first])
        self.assertEqual(1, actual['counts']['INCOMPLETE'])
        row = [row for row in actual['qa'] if row['qa'] == 'QA-ORG-01'][0]
        self.assertEqual(['PASS', 'NOT-RUN', 'NOT-RUN'], [lane['result'] for lane in row['lanes']])
        self.assertEqual(first['cases'][0]['evidence'], row['lanes'][0]['evidence'])
        self.assertEqual({'identity': 'synthetic-test-01'}, actual['runtime_refs'])
        self.assertEqual('1' * 64, actual['source_sha256'])
        second = submitted(1)
        next(case for case in second['cases'] if case['qa'] == 'QA-ORG-01')['result'] = 'FAIL'
        self.assertEqual(1, EVIDENCE.reconcile(BATCHES, [second, first])['counts']['FAIL-REPORTED'])

    def test_all_reported_passes_are_only_ready_for_review(self):
        result = EVIDENCE.reconcile(BATCHES, [submitted(1), submitted(0)])
        self.assertEqual(22, result['counts']['REVIEW-REQUIRED'])
        self.assertNotIn('PASS', result['counts'])

    def test_rejects_bad_shapes_duplicate_entries_and_different_source_inputs(self):
        first = submitted(0)
        edits = (
            lambda r: r.update(schema=True),
            lambda r: r.update(scope='db-fixture'),
            lambda r: r.update(runtime_ref='https://example.invalid'),
            lambda r: r['cases'].append(deepcopy(r['cases'][0])),
            lambda r: r['cases'][0].update(lane='not-planned'),
            lambda r: r['cases'][0].update(qa='QA-IAM-99'),
            lambda r: r['cases'][0].update(evidence=None),
            lambda r: r['cases'][0].update(result='NOT-RUN'),
            lambda r: r['cases'][0].update(result='STATIC'),
        )
        for change in edits:
            broken = deepcopy(first)
            change(broken)
            with self.assertRaises(ValueError):
                EVIDENCE.reconcile(BATCHES, [broken])
        second = submitted(1)
        second['source_sha256'] = '3' * 64
        with self.assertRaisesRegex(ValueError, 'different source'):
            EVIDENCE.reconcile(BATCHES, [first, second])
        with self.assertRaisesRegex(ValueError, 'duplicate batch'):
            EVIDENCE.reconcile(BATCHES, [first, first])

    def test_duplicate_json_fields_are_rejected(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'duplicate.json'
            path.write_text('{"result":"FAIL","result":"PASS"}', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'duplicate JSON'):
                EVIDENCE.load(path)
