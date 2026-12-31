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

    def test_jdbc_plan_preserves_distinct_owner_and_runtime_and_sealed_inputs(self):
        plan = PLAN.jdbc_build()
        self.assertEqual("NOT-RUN", plan["execution"])
        self.assertIs(plan["requires_explicit_runtime_approval"], True)
        self.assertEqual("127.0.0.1", plan["connection"]["host"])
        fence, pool = plan["sequences"]
        self.assertEqual(["oa_stage03a_fence_fixture", "oa_stage03a_pool_fixture"],
                         [fence["database"], pool["database"]])
        for spec, owner, version, role, count, prefix in (
            (fence, "oa_fence_owner", 7, "oa_fence_owner", 2, "FENCE"),
            (pool, "oa_pool_fixture_owner", 3, "oa_runtime", 1, "POOL"),
        ):
            steps = spec["steps"]
            self.assertEqual(list(range(1, version + 1)), [s["version"] for s in steps if s["kind"] == "migration"])
            self.assertTrue(all(s["role"] == owner for s in steps[:-1]))
            self.assertEqual(("verify-jdbc", role, count), (steps[-1]["kind"], steps[-1]["role"], steps[-1]["expected_tests"]))
            self.assertEqual({f"OA_STAGE03A_RUN_{prefix}_FIXTURE": "disposable-loopback"}, steps[-1]["activation"])
            for step in steps:
                self.assertEqual(step["sha256"], hashlib.sha256((ROOT / step["path"]).read_bytes()).hexdigest())
        self.assertEqual(["seed"], [s["kind"] for s in pool["steps"][3:-1]])
        self.assertEqual("qa/fixtures/stage03a_identity.sql", pool["steps"][3]["path"])

    def test_result_comparison_refuses_partial_reordered_or_different_inputs(self):
        def result():
            return {"postgresql": "17.12", "transport": "private Unix socket only", "cleanup": "PASS",
                    "checks": [dict(step, database=seq["database"], id=f"{seq['database']}-{i:02}",
                                    status="PASS", exit_code=0)
                               for seq in PLAN.build()["sequences"] for i, step in enumerate(seq["steps"], 1)]}

        self.assertEqual(44, PLAN.verify_sql_result(result())["steps"])
        partial = result()
        partial["checks"].pop()
        with self.assertRaisesRegex(ValueError, "all planned steps"):
            PLAN.verify_sql_result(partial)
        reordered = result()
        reordered["checks"][27:29] = reversed(reordered["checks"][27:29])
        with self.assertRaisesRegex(ValueError, "disposable-main-28"):
            PLAN.verify_sql_result(reordered)
        for key, value in [("sha256", "0" * 64), ("role", "oa_runtime"), ("status", "NOT-RUN"), ("exit_code", False)]:
            with self.subTest(key=key):
                mismatch = result()
                mismatch["checks"][0][key] = value
                with self.assertRaisesRegex(ValueError, "disposable-main-01"):
                    PLAN.verify_sql_result(mismatch)
        unclean = result()
        unclean["cleanup"] = "NOT-RUN"
        with self.assertRaisesRegex(ValueError, "scope and cleanup"):
            PLAN.verify_sql_result(unclean)

    def test_jdbc_reports_require_exact_cases_and_reject_skips_and_failures(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for cls, methods in PLAN.JDBC_TESTS.items():
                pkg = "internal.intelligentoa.bootstrap." + ("pm01." if cls.startswith("Pm01") else "")
                path = directory / f"TEST-{pkg}{cls}.xml"
                cases = "".join(f'<testcase classname="{pkg}{cls}" name="{name}"/>' for name in methods)
                good = f'<testsuite name="{pkg}{cls}" tests="{len(methods)}" failures="0" errors="0" skipped="0">{cases}</testsuite>'
                path.write_text(good, encoding="utf-8")
            self.assertEqual([2, 1], [s["cases"] for s in PLAN.verify_jdbc_reports(directory)["suites"]])
            for bad in (good.replace('skipped="0"', 'skipped="1"'), good.replace(methods[0], 'other'),
                        good.replace('/>', '><error/></testcase>'), '<!DOCTYPE a>' + good):
                path.write_text(bad, encoding="utf-8")
                with self.assertRaises(ValueError):
                    PLAN.verify_jdbc_reports(directory)

    def test_refuses_partial_migrations_and_external_input(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(ValueError, "V001"):
                PLAN.build(root)
            link = root / "external.sql"
            link.symlink_to(ROOT / "db/verification/stage03a_identity_rls.sql")
            with self.assertRaisesRegex(ValueError, "out-of-tree"):
                PLAN.artifact(root, link)
