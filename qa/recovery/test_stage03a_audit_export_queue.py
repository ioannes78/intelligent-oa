"""Offline drift guards for V013/V014 and JDBC; does not execute SQL."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
DDL = ROOT / 'db/oa/V013__stage03a_audit_export_queue.sql'
APPEND_DDL = ROOT / 'db/oa/V014__stage03a_audit_export_queued_audit.sql'
JAVA_ROOT = ROOT / 'apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit'
JAVA = JAVA_ROOT / 'JdbcAuditExportJobs.java'
FIELDS = ('tenant_id requested_account_id requested_appointment_id command_key id requested_person_id '
          'requested_session_id company_id context_version account_epoch tenant_epoch window_from window_to '
          'approval_ref approval_version approver_person_id read_version export_version').split()


def compact(text):
    return ' '.join(text.split())


class AuditExportQueueContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ddl = compact(re.sub(r'(?m)^\s*--.*$', '', DDL.read_text()))
        cls.java = compact(JAVA.read_text())

    def test_jdbc_writes_only_the_fixed_metadata(self):
        table = self.ddl.split('CREATE TABLE ops.audit_export_job (', 1)[1].split('CONSTRAINT', 1)[0]
        for col in FIELDS:
            self.assertRegex(table, rf'\b{col}\s+(?:uuid|bigint|timestamptz|varchar\(64\))')
        insert = self.java.split('insert into ops.audit_export_job (', 1)[1].split('"""', 1)[0]
        cols, values = insert.split(') select ', 1)
        self.assertEqual([c.strip() for c in cols.split(',')], FIELDS + ['export_policy_revision'])
        self.assertEqual(values.count('?'), 20)  # 19 columns plus bound tenant guard
        self.assertIn('where iam.current_tenant() = ?::uuid', values)
        self.assertNotIn('ON CONFLICT', self.java.upper())
        self.assertNotIn('ops.audit_record', self.java)
        self.assertIn("DEFAULT 'QUEUED'", table)

    def test_lock_then_lookup_and_namespaced_uniqueness(self):
        self.assertIn("'oa:audit-export:v1:'", self.java)
        self.assertIn('pg_try_advisory_xact_lock', self.java)
        self.assertRegex(self.java, r'lock\(c, current, key\);.*?c\.prepareStatement\(FIND\)')
        self.assertIn('UNIQUE (tenant_id, requested_account_id, requested_appointment_id, command_key)', self.ddl)
        self.assertIn('PRIMARY KEY (tenant_id, id)', self.ddl)

    def test_owner_only_and_independent_approval_invariants(self):
        self.assertIn('FORCE ROW LEVEL SECURITY', self.ddl)
        self.assertIn('BEFORE UPDATE OR DELETE OR TRUNCATE ON ops.audit_export_job', self.ddl)
        self.assertIn('REVOKE ALL ON TABLE ops.audit_export_job FROM PUBLIC, oa_runtime', self.ddl)
        self.assertNotRegex(self.ddl, r'\bGRANT\s+\w+\s+ON\b')
        self.assertIn('CHECK (requested_person_id <> approver_person_id)', self.ddl)
        self.assertIn('EXTRACT(EPOCH FROM window_to) - EXTRACT(EPOCH FROM window_from) <= 2678400', self.ddl)
        self.assertNotRegex(self.ddl, r'FOREIGN KEY \(tenant_id, (?:approval_ref|approver_person_id|read_version|export_version)\)')


class AuditExportAppendContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ddl = compact(re.sub(r'(?m)^\s*--.*$', '', APPEND_DDL.read_text()))
        cls.java = compact((JAVA_ROOT / 'JdbcAuditExportQueuedAudit.java').read_text())

    def test_explicit_policy_revision_and_closed_privileges(self):
        change = self.ddl.split('ALTER TABLE ops.audit_export_job', 1)[1].split(';', 1)[0]
        self.assertIn('ADD COLUMN export_policy_revision bigint NOT NULL', change)
        self.assertIn('CHECK (export_policy_revision >= 0)', change)
        self.assertNotIn('DEFAULT', change)
        self.assertIn('SECURITY INVOKER SET search_path = pg_catalog SET row_security = on', self.ddl)
        self.assertIn('REVOKE ALL ON FUNCTION ops.append_audit_export_queued(uuid, uuid, text) FROM PUBLIC, oa_runtime', self.ddl)
        self.assertNotRegex(self.ddl, r'\bGRANT\s+\w+\s+ON\b')

    def test_minimal_append_and_sql_signature(self):
        self.assertIn('ops.append_audit_export_queued(?::uuid, ?::uuid, ?::text)', self.java)
        self.assertIn("'audit-export-queue-v1'", self.ddl)
        self.assertIn("'audit.export'", self.ddl)
        self.assertIn("refs := jsonb_build_object('jobId', p_job, 'companyId', actor_company)", self.ddl)
        self.assertNotIn('approval_ref', self.ddl)
        self.assertNotIn('ON CONFLICT', self.ddl)
        self.assertTrue(self.ddl.index('pg_try_advisory_xact_lock') < self.ddl.index('SELECT a.seq + 1'))


class AuditExportQueueProofContract(unittest.TestCase):
    def test_owner_only_read_only_exact_predicate(self):
        ddl = ROOT / 'db/oa/V015__stage03a_audit_export_queue_proof.sql'
        sql = compact(re.sub(r'(?m)^\s*--.*$', '', ddl.read_text()))
        self.assertIn('RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER', sql)
        self.assertIn('SET search_path = pg_catalog SET row_security = on', sql)
        self.assertIn('REVOKE ALL ON FUNCTION ops.has_audit_export_queue_proof(uuid, uuid) FROM PUBLIC, oa_runtime', sql)
        self.assertNotRegex(sql, r'\b(?:GRANT\s+\w+\s+ON\b|INSERT INTO\b|DELETE FROM\b|UPDATE\s+ops\.)')
        self.assertLess(sql.index('IF p_tenant IS DISTINCT FROM bound_tenant'), sql.index('RETURN EXISTS'))
        for fragment in ("(a.tenant_id, a.id) = (j.tenant_id, j.id)", "'audit-export-queue-v1'", "'audit.export'",
                         'a.actor_id = j.requested_account_id AND a.assignment_id = j.requested_appointment_id',
                         'a.policy_version = j.export_policy_revision',
                         "a.resource_ref = jsonb_build_object('jobId', j.id, 'companyId', j.company_id)",
                         'a.occurred_at >= j.queued_at'):
            self.assertIn(fragment, sql)
        java = compact((JAVA_ROOT / 'JdbcAuditExportAttempts.java').read_text())
        self.assertIn('and ops.has_audit_export_queue_proof(tenant_id, id) limit 2', java)
        self.assertNotIn('ops.audit_record', java)


class AuditExportAttemptContract(unittest.TestCase):
    def test_single_attempt_and_fresh_clock_before_final_consumption(self):
        ddl = ROOT / 'db/oa/V016__stage03a_audit_export_attempt.sql'
        sql = compact(re.sub(r'(?m)^\s*--.*$', '', ddl.read_text()))
        self.assertIn('PRIMARY KEY (tenant_id, job_id)', sql)
        self.assertIn('FOREIGN KEY (tenant_id, job_id) REFERENCES ops.audit_export_job (tenant_id, id)', sql)
        self.assertIn('FORCE ROW LEVEL SECURITY', sql)
        self.assertIn('REVOKE ALL ON TABLE ops.audit_export_attempt FROM PUBLIC, oa_runtime', sql)
        self.assertNotRegex(sql, r'\bGRANT\s+\w+\s+ON\b')
        consume = sql.split('AS $consume$', 1)[1].split('END $consume$', 1)[0]
        self.assertIn('AND ops.has_audit_export_queue_proof(p_tenant, p_job) FOR UPDATE OF a NOWAIT', consume)
        self.assertLess(consume.index('FOR UPDATE OF a NOWAIT'), consume.index('WITH observed AS MATERIALIZED (SELECT clock_timestamp() AS consumed_time)'))
        self.assertEqual(1, consume.count('clock_timestamp()'))
        self.assertIn('observed.consumed_time >= a.available_from', consume)
        self.assertIn('observed.consumed_time < least(a.available_until, p_deadline)', consume)
        self.assertIn("SET state = 'CONSUMED', consumed_at = observed.consumed_time", consume)
        self.assertNotIn('INSERT INTO', consume)
        java = compact((JAVA_ROOT / 'AuditExportExecution.java').read_text())
        self.assertRegex(java, r'phase\.stage\(c, job, attemptId, export, deadline\) != 1\s*\|\|\s*consumption\.consume\(c, worker, job, attemptId, deadline\) != 1')


if __name__ == '__main__':
    unittest.main()
