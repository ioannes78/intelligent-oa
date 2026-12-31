"""Static checks of the current PM-55 denial storage gap; no SQL is executed."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
SQL = ROOT / "db/oa"
AUDIT = ROOT / "apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit"


def sql(name):
    path, = SQL.glob(f"*__{name}.sql")
    return re.sub(r"\s+", " ", re.sub(r"(?m)--[^\n]*", "", path.read_text(encoding="utf-8")))


class DenialStorageBoundaryTest(unittest.TestCase):
    def test_existing_appenders_cannot_be_reused_as_generic_denial_writers(self):
        identity = sql("stage03a_audit_append")
        org = sql("stage03a_org_audit")
        self.assertIn("policy_version bigint NOT NULL CHECK (policy_version >= 0)", identity)
        self.assertIn("p_action NOT IN ('profile.read', 'context.switch')", identity)
        self.assertIn("a.id = p_actor_id", identity)
        self.assertIn("TO oa_runtime;", identity)
        actions = re.search(r'p_action COLLATE pg_catalog\."C" NOT IN \(([^)]*)\)', org)
        self.assertIsNotNone(actions)
        self.assertNotIn("'audit.read'", actions[1])
        self.assertNotIn("'audit.export'", actions[1])
        self.assertIn("a.id = p_actor_id AND x.id = p_assignment_id", org)
        self.assertIn("FROM PUBLIC, oa_runtime;", org)

    def test_fixed_pm55_projection_and_success_append_remain_separate(self):
        read = sql("stage03a_audit_grant_read_projection")
        queue = sql("stage03a_audit_export_queued_audit")
        self.assertIn("= 'grant-execution-v1'", read)
        self.assertIn("= 'ALLOW'", read)
        self.assertIn("'audit-export-queue-v1'", queue)
        self.assertIn("action CONSTANT text := 'audit.export'", queue)
        self.assertIn("action, refs, policy_revision, 'ALLOW', 'AUTHORIZED'", queue)
        self.assertNotIn("'ACCESS_DENIED'", queue)

    def test_event_boundary_does_not_carry_raw_or_unverified_attribution(self):
        text = (AUDIT / "AuditAccessDenial.java").read_text(encoding="utf-8")
        shape = re.search(r"record AuditAccessDenial\(([^)]*)\)", text)
        self.assertIsNotNone(shape)
        self.assertEqual(["UUID tenant", "UUID person", "UUID appointment", "AttemptedAction action", "UUID trace"],
                         [part.strip() for part in shape[1].split(",")])
        self.assertIn('return "DENY";', text)
        self.assertIn('return "ACCESS_DENIED";', text)
        self.assertIn("void appendUnconfirmed();", text)
