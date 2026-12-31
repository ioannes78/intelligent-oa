"""Offline drift guards for V012; no SQL is parsed or executed."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
MIGRATION = ROOT / 'db/oa/V012__stage03a_audit_grant_read_projection.sql'
ADAPTER = ROOT / ('apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/'
                  'audit/JdbcAuditGrantRows.java')


def compact(s):
    return ' '.join(s.split())


class AuditProjectionContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sql = re.sub(r'(?m)^\s*--.*$', '', MIGRATION.read_text(encoding='utf-8'))
        cls.sql = compact(sql)
        cls.java = ADAPTER.read_text(encoding='utf-8')
        cls.declaration, cls.body = cls.sql.split('AS $page$', 1)
        cls.query = cls.body.split('RETURN QUERY', 1)[1].split('END $page$', 1)[0]

    def test_fixed_wire_parameters_and_metadata_projection(self):
        self.assertRegex(self.declaration, r'RETURNS TABLE \(tenant_id uuid, scoped_company text, id uuid, action_code text, outcome text, occurred_at timestamptz\)')
        self.assertIn('select a.tenant_id, a.scoped_company, a.id, a.action_code, a.outcome, a.occurred_at', self.java)
        self.assertRegex(compact(self.java), r'ops\.read_grant_audit_page\(\?::uuid, \?::uuid, \?::timestamptz, \?::timestamptz, \?::timestamptz, \?::uuid, \?::integer\)')
        self.assertNotIn('ops.audit_record', self.java)

    def test_no_privilege_grant_or_base_table_mutation(self):
        self.assertIn('SECURITY DEFINER SET search_path = pg_catalog SET row_security = on', self.declaration)
        self.assertIn('relrowsecurity AND relforcerowsecurity', self.declaration)
        self.assertIn('REVOKE ALL ON FUNCTION ops.read_grant_audit_page(uuid, uuid, timestamptz, timestamptz, timestamptz, uuid, integer) FROM PUBLIC, oa_runtime;', self.sql)
        self.assertNotRegex(self.sql, r'\bGRANT\s+\w+\s+ON\b|\b(?:INSERT INTO|UPDATE|DELETE FROM|ALTER TABLE)\s+ops\.audit_record\b')
        self.assertNotRegex(self.body.split('END $page$', 1)[0], r'(?i)\bEXECUTE\b')

    def test_history_bounds_and_filters_precede_pagination(self):
        guards = ('p_tenant <> bound_tenant', 'p_limit NOT BETWEEN 2 AND 101',
                  '2678400', '(p_after_at IS NULL) <> (p_after_id IS NULL)')
        for guard in guards:
            self.assertIn(guard, self.body.split('RETURN QUERY', 1)[0])
        for text in ('a.tenant_id = bound_tenant', "'grant-execution-v1'", "'HUMAN'", "'ALLOW'",
                     "('grant.activate', 'grant.revoke')", "jsonb_typeof(a.resource_ref -> 'companyId') = 'string'",
                     'p_company::pg_catalog.text', 'a.occurred_at >= p_from AND a.occurred_at < p_to',
                     '(a.occurred_at, a.id) > (p_after_at, p_after_id)'):
            self.assertIn(text, self.query.split('ORDER BY', 1)[0])
        self.assertTrue(self.query.strip().endswith('ORDER BY a.occurred_at, a.id LIMIT p_limit;'))
        self.assertNotIn('iam.appointment', self.query)


if __name__ == '__main__':
    unittest.main()
