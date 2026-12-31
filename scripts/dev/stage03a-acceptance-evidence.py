#!/usr/bin/env python3
"""Reconcile lane results for review. Never validate provenance or close product QA."""
import argparse
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
PLAN = ROOT / 'qa/fixtures/stage03a-acceptance-batches.json'
SHA = re.compile(r'[0-9a-f]{64}')
REF = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, 'duplicate JSON property')
        obj[key] = value
    return obj


def load(path):
    def bad_constant(_):
        raise ValueError('invalid JSON constant')
    with path.open('rb') as file:
        raw = file.read(262145)
    require(len(raw) <= 262144, 'input exceeds report size limit')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_pairs, parse_constant=bad_constant)
    except RecursionError as exc:
        raise ValueError('report JSON is too deeply nested') from exc


def template(batch):
    return {'schema': 1, 'batch': batch['id'], 'scope': 'synthetic-product-runtime',
            'source_sha256': None, 'runtime_ref': None,
            'cases': [{'lane': lane['id'], 'qa': qa, 'result': 'NOT-RUN', 'evidence': None}
                      for lane in batch['lanes'] for qa in lane['qa']]}


def keys(obj, expected):
    return isinstance(obj, dict) and obj.keys() == expected.keys()


def token(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def reconcile(batches, reports):
    lookup = {batch['id']: batch for batch in batches}
    by_batch = {}
    source_digests = set()
    runtime_refs = {}
    for report in reports:
        require(isinstance(report, dict) and isinstance(report.get('batch'), str) and report['batch'] in lookup,
                'unknown batch report')
        batch_id = report['batch']
        require(batch_id not in by_batch, 'duplicate batch report')
        t = template(lookup[batch_id])
        require(keys(report, t) and type(report['schema']) is int and report['schema'] == 1
                and report['scope'] == t['scope'] and isinstance(report['cases'], list), 'invalid report envelope')
        expected = {(item['lane'], item['qa']) for item in t['cases']}
        states = {}
        for item in report['cases']:
            require(keys(item, {'lane': None, 'qa': None, 'result': None, 'evidence': None})
                    and all(isinstance(item[name], str) for name in ('lane', 'qa', 'result')), 'invalid case entry')
            case = item['lane'], item['qa']
            require(case in expected and case not in states, 'unplanned or duplicate lane/QA entry')
            result, evidence = item['result'], item['evidence']
            if result == 'NOT-RUN':
                require(evidence is None, 'NOT-RUN cannot claim evidence')
            else:
                require(result in {'PASS', 'FAIL'} and keys(evidence, {'ref': None, 'sha256': None})
                        and token(REF, evidence['ref']) and token(SHA, evidence['sha256']), 'executed entry lacks evidence metadata')
            states[case] = {'result': result, 'evidence': evidence}
        if any(entry['result'] != 'NOT-RUN' for entry in states.values()):
            require(token(SHA, report['source_sha256']) and token(REF, report['runtime_ref']),
                    'executed report must identify reviewed source and runtime')
            source_digests.add(report['source_sha256'])
            runtime_refs[batch_id] = report['runtime_ref']
        else:
            require(report['source_sha256'] is None and report['runtime_ref'] is None,
                    'unexecuted report must not claim a runtime')
        by_batch[batch_id] = states

    require(len(source_digests) <= 1, 'executed batches refer to different source snapshots')
    rows = {}
    for batch in batches:
        batch_id = batch['id']
        for item in template(batch)['cases']:
            lane, qa = item['lane'], item['qa']
            entry = by_batch.get(batch_id, {}).get((lane, qa), {'result': 'NOT-RUN', 'evidence': None})
            rows.setdefault(qa, []).append({'batch': batch_id, 'lane': lane, **entry})
    counts = dict.fromkeys(('NOT-RUN', 'INCOMPLETE', 'FAIL-REPORTED', 'REVIEW-REQUIRED'), 0)
    qa_rows = []
    for qa, parts in sorted(rows.items()):
        states = {part['result'] for part in parts}
        status = ('FAIL-REPORTED' if 'FAIL' in states else 'NOT-RUN' if states == {'NOT-RUN'}
                  else 'INCOMPLETE' if 'NOT-RUN' in states else 'REVIEW-REQUIRED')
        counts[status] += 1
        qa_rows.append({'qa': qa, 'review_state': status, 'lanes': parts})
    return {'scope': 'Report completeness only; not provenance, approval, or product acceptance',
            'source_sha256': next(iter(source_digests), None), 'runtime_refs': runtime_refs,
            'counts': counts, 'qa': qa_rows}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--template', choices=('identity', 'business'), help='emit a NOT-RUN report template to stdout')
    cli.add_argument('reports', nargs='*', type=Path, help='read private report JSON; no report means all NOT-RUN')
    args = cli.parse_args()
    if (args.template and args.reports) or len(args.reports) > 2:
        cli.error('select one template or supply at most two reports')
    try:
        batches = load(PLAN)['batches']
        result = (template(next(batch for batch in batches if batch['id'] == args.template)) if args.template
                  else reconcile(batches, [load(path) for path in args.reports]))
    except (OSError, ValueError):
        cli.exit(1, 'Evidence input rejected; check the report envelope, lane/QA inventory, and source snapshot.\n')
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
