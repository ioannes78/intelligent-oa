import hashlib
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/dev/stage03a-db-verification-plan.py"
SPEC = importlib.util.spec_from_file_location("db_plan", SCRIPT)
PLAN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PLAN)


class DbVerificationPlanTest(unittest.TestCase):
    def test_scope_roles_checkpoints_and_exact_hashes(self):
        plan = PLAN.build()
        self.assertEqual("NOT-RUN", plan["execution"])
        self.assertIs(plan["requires_explicit_runtime_approval"], True)
        main, directory = plan["sequences"]
        self.assertEqual(["disposable-main", "oa_stage03a_directory_fixture"], [main["database"], directory["database"]])
        self.assertEqual([37, 7], [len(s["steps"]) for s in plan["sequences"]])
        for sequence in plan["sequences"]:
            for step in sequence["steps"]:
                self.assertEqual(step["sha256"], hashlib.sha256((ROOT / step["path"]).read_bytes()).hexdigest())
        critical = [(s["kind"], s["version"], s["role"]) for s in main["steps"] if 13 <= s["version"] <= 14]
        self.assertEqual([(k, v, r) for v in (13, 14) for k, r in (("migration", "owner"), ("verify", "owner"), ("verify", "oa_runtime"))], critical)
        self.assertEqual([(s["role"], s["psql_variables"]) for s in directory["steps"] if s["kind"] == "verify"],
                         [("oa_directory_owner", {"oa_directory_fixture": "disposable"}), ("oa_runtime", {"oa_directory_fixture": "disposable"})])

    def test_refuses_partial_migrations_and_external_input(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(ValueError, "V001"):
                PLAN.build(root)
            link = root / "external.sql"
            link.symlink_to(ROOT / "db/verification/stage03a_identity_rls.sql")
            with self.assertRaisesRegex(ValueError, "out-of-tree"):
                PLAN.artifact(root, link)
