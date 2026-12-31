"""Guard the offline directory fixture artifacts. Does not execute or parse PostgreSQL."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
VERIFICATION = ROOT / "db/verification"
OWNER = VERIFICATION / "stage03a_directory_projection.sql"
RUNTIME = VERIFICATION / "stage03a_directory_runtime_acl.sql"


def source(path):
    sql = path.read_text(encoding="utf-8")
    return re.sub(r"\s+", " ", re.sub(r"(?m)--[^\n]*", "", sql)).strip().lower()


class DirectoryDatabaseFixtureTest(unittest.TestCase):
    def test_both_scripts_require_opt_in_and_disposable_database_then_rollback(self):
        for path, role in ((OWNER, "oa_directory_owner"), (RUNTIME, "oa_runtime")):
            with self.subTest(path=path.name):
                self.assertTrue(path.read_text(encoding="utf-8").startswith("-- NOT-RUN."))
                text = source(path)
                required = (r"\set on_error_stop on", "begin isolation level read committed;",
                            "set local row_security = on;", "set local statement_timeout = '3s';",
                            "current_setting('oa.directory_fixture') <> 'disposable'",
                            "current_database() <> 'oa_stage03a_directory_fixture'", f"current_user <> '{role}'",
                            "current_user <> session_user", "rolsuper or r.rolbypassrls", "relforcerowsecurity")
                for fragment in required:
                    self.assertIn(fragment, text)
                self.assertEqual(1, text.count("rollback;"))
                self.assertNotRegex(text, r"(?:^|;|\$\$)\s*(?:commit|grant|revoke|alter|truncate)\b|\\(?:connect|include|!)\b")
                self.assertIn("iam.current_tenant() is not null", text.split("rollback;", 1)[1])

    def test_owner_verifies_projected_lookahead_and_keyset_before_limit(self):
        text = source(OWNER)
        self.assertIn("create function pg_temp.project_people", text)
        self.assertIn("case when p.id = any (named) then p.name::text end", text)
        self.assertIn("and p.id = any (visible) and (after_id is null or p.id > after_id) order by p.id limit fetch_rows", text)
        self.assertIn("a.valid_from <= checked_at and (a.valid_to is null or checked_at < a.valid_to)", text)
        self.assertIn("first_page is distinct from jsonb_build_array(", text)
        self.assertIn("next_page is distinct from jsonb_build_array(first_page->1)", text)
        self.assertIn("tenant_id = other_t", text)
        self.assertNotIn("security definer", text)

    def test_runtime_documents_base_column_exposure_and_rejects_lock_and_write(self):
        text = source(RUNTIME)
        self.assertIn("not has_column_privilege('iam.person','name','select')", text)
        self.assertIn("not has_column_privilege('iam.person','person_no','select')", text)
        self.assertIn("not pg_has_role(relowner, 'member')", text)
        self.assertIn("iam.org_write_guard for share nowait", text)
        self.assertIn("iam.current_tenant() for share nowait", text)
        self.assertIn("update iam.person set name = 'synthetic never written' where false;", text)
        self.assertEqual(3, text.count("exception when insufficient_privilege"))
        self.assertNotIn("insert into", text)
