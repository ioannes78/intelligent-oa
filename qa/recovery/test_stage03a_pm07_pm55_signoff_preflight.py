import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import importlib.util

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/dev/stage03a-pm07-pm55-signoff-preflight.py"
spec = importlib.util.spec_from_file_location("stage03a_pm07_pm55_signoff_preflight", SCRIPT)
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


def check(index):
    return preflight.validate(json.dumps(index).encode())


def filled_lane(index, key):
    lane = index["lanes"][key]
    prefix = "PM07" if key.startswith("pm07") else "PM55"
    lane["submission"] = "FOR_HUMAN_REVIEW"
    for number, field in enumerate(lane["people"], start=100):
        lane["people"][field] = f"{prefix}-PRIVATE-PERSON-{number:032x}"
    for number, field in enumerate(lane["record_refs"], start=200):
        lane["record_refs"][field] = f"{prefix}-PRIVATE-RECORD-{number:032x}"
    if key.startswith("pm07"):
        lane["reviewer_template"] = "R11"
        lane["proposed_operation"] = "grant.activate"
    if "positive_case_history" in lane:
        history = lane["positive_case_history"]
        history["execution_action"] = "grant.revoke"
        for number, field in enumerate(history["record_refs"], start=400):
            history["record_refs"][field] = f"{prefix}-PRIVATE-RECORD-{number:032x}"
    return lane


class SignoffPreflightTest(unittest.TestCase):
    def source_fixture(self, root, drift=None, head=preflight.BASELINE):
        for paths in preflight.SOURCE_STAGES.values():
            for name in paths:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"drift" if name == drift else b"fixed")

        def fixture_git(path, *args):
            self.assertEqual(root, path)
            if args == ("rev-parse", "--show-toplevel"):
                return str(root).encode() + b"\n"
            if args == ("rev-parse", "HEAD"):
                return head.encode() + b"\n"
            self.assertEqual("show", args[0])
            self.assertTrue(args[1].startswith(preflight.BASELINE + ":"))
            return b"fixed"
        return fixture_git

    def test_source_provenance_never_claims_live_history(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            with patch.object(preflight, "_git", side_effect=self.source_fixture(root)):
                result = preflight.inspect_source(root)
        self.assertEqual("PINNED_SOFTWARE_SOURCES_ONLY", result["result_type"])
        self.assertFalse(result["history_rows_verified"])
        self.assertFalse(result["business_approval_verified"])
        self.assertFalse(result["runtime_use"])
        self.assertEqual(len(preflight.SOURCE_STAGES), len(result["stages"]))

    def test_source_provenance_rejects_same_length_v011_drift(self):
        path = "db/oa/V011__stage03a_grant_execution_audit.sql"
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            with patch.object(preflight, "_git", side_effect=self.source_fixture(root, drift=path)):
                with self.assertRaisesRegex(preflight.Rejected, "source drift.*V011"):
                    preflight.inspect_source(root)

    def test_source_provenance_rejects_wrong_head(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            with patch.object(preflight, "_git", side_effect=self.source_fixture(root, head="1" * 40)):
                with self.assertRaisesRegex(preflight.Rejected, "checkout is not pinned"):
                    preflight.inspect_source(root)

    def test_blank_template_keeps_all_lanes_open(self):
        result = check(preflight.template())
        self.assertEqual(6, len(result["lanes"]))
        self.assertTrue(all(x["status"] == "NEEDS_INPUT" for x in result["lanes"].values()))
        self.assertFalse(result["references_resolved"])
        self.assertFalse(result["authorization_granted"])
        self.assertFalse(result["qa_updated"])

    def test_individual_decisions_are_independent(self):
        index = preflight.template()
        filled_lane(index, "pm07_reject")
        result = check(index)["lanes"]
        self.assertEqual("READY_FOR_HUMAN_REVIEW", result["pm07_reject"]["status"])
        self.assertFalse(result["pm07_reject"]["runtime_use"])
        self.assertEqual("NEEDS_INPUT", result["pm07_approve"]["status"])
        self.assertEqual("NEEDS_INPUT", result["pm55_query"]["status"])

    def test_separate_export_phases_never_inferred_from_queue(self):
        index = preflight.template()
        filled_lane(index, "pm55_export_queue")
        result = check(index)["lanes"]
        self.assertEqual("READY_FOR_HUMAN_REVIEW", result["pm55_export_queue"]["status"])
        self.assertEqual("NEEDS_INPUT", result["pm55_export_generate"]["status"])
        self.assertEqual("NEEDS_INPUT", result["pm55_export_download"]["status"])

    def test_ready_requires_opt_in_submission(self):
        index = preflight.template()
        lane = filled_lane(index, "pm55_export_download")
        for submission, status in (("PENDING", "PENDING"), ("DEFERRED", "DEFERRED"),
                                   ("FOR_HUMAN_REVIEW", "READY_FOR_HUMAN_REVIEW")):
            with self.subTest(submission=submission):
                lane["submission"] = submission
                self.assertEqual(status, check(index)["lanes"]["pm55_export_download"]["status"])

    def test_incomplete_review_request_reports_missing_not_ready(self):
        index = preflight.template()
        lane = filled_lane(index, "pm55_export_generate")
        lane["record_refs"]["service_identity_and_exclusive_attempt"] = None
        result = check(index)["lanes"]["pm55_export_generate"]
        self.assertEqual("NEEDS_INPUT", result["status"])
        self.assertEqual(["record_refs.service_identity_and_exclusive_attempt"], result["missing"])

    def test_query_needs_traced_historical_source(self):
        index = preflight.template()
        lane = filled_lane(index, "pm55_query")
        lane["positive_case_history"]["record_refs"]["original_proposal_resource_company"] = None
        result = check(index)["lanes"]["pm55_query"]
        self.assertEqual("NEEDS_INPUT", result["status"])
        self.assertEqual(["positive_case_history.record_refs.original_proposal_resource_company"], result["missing"])

    def test_wrong_history_never_counts_as_positive_v011(self):
        for field, replacement in (("migration", "V014"), ("stream", "audit-export-queue-v1"),
                                   ("outcome", "DENY"), ("execution_action", "grant.approve")):
            with self.subTest(field=field):
                index = preflight.template()
                lane = filled_lane(index, "pm55_query")
                lane["positive_case_history"][field] = replacement
                with self.assertRaises(preflight.Rejected):
                    check(index)

    def test_pm07_cannot_count_as_pm08_execution(self):
        index = preflight.template()
        lane = filled_lane(index, "pm07_approve")
        lane["scope"]["action"] = "grant.activate"
        with self.assertRaisesRegex(preflight.Rejected, "fixed scope"):
            check(index)

    def test_exact_scope_for_read_and_export(self):
        for key, field, replacement in (
            ("pm55_query", "projection", ["id", "actor", "reason"]),
            ("pm55_query", "role", "R02"),
            ("pm55_query", "window", "ALL_HISTORY"),
            ("pm55_export_queue", "required_actions", ["audit.export"]),
            ("pm55_export_download", "path", "/api/v1/audit/exports/test/download"),
        ):
            with self.subTest(key=key, field=field):
                index = preflight.template()
                lane = filled_lane(index, key)
                lane["scope"][field] = replacement
                with self.assertRaises(preflight.Rejected):
                    check(index)

    def test_pm07_natural_person_separation(self):
        for other in ("requester", "beneficiary", "delegation_approver"):
            with self.subTest(other=other):
                index = preflight.template()
                lane = filled_lane(index, "pm07_approve")
                lane["people"][other] = lane["people"]["decision_actor"]
                with self.assertRaisesRegex(preflight.Rejected, "separation"):
                    check(index)

    def test_export_self_approval_and_configuration_self_review_rejected(self):
        for primary, other in (("requester", "export_approver"),
                               ("configuration_executor", "technical_reviewer")):
            index = preflight.template()
            lane = filled_lane(index, "pm55_export_queue")
            lane["people"][other] = lane["people"][primary]
            with self.assertRaisesRegex(preflight.Rejected, "separation"):
                check(index)

    def test_record_types_and_tenant_company_separation(self):
        index = preflight.template()
        lane = filled_lane(index, "pm55_query")
        lane["record_refs"]["pilot_company"] = lane["record_refs"]["tenant"]
        with self.assertRaisesRegex(preflight.Rejected, "separate opaque"):
            check(index)
        lane["record_refs"]["pilot_company"] = lane["people"]["technical_reviewer"]
        with self.assertRaisesRegex(preflight.Rejected, "opaque reference"):
            check(index)

    def test_unknown_fields_and_frozen_revision_rejected(self):
        index = preflight.template()
        index["lanes"]["pm55_query"]["real_person_name"] = "fixture"
        with self.assertRaisesRegex(preflight.Rejected, "unexpected fields"):
            check(index)
        index = preflight.template()
        index["baseline_commit"] = "0" * 40
        with self.assertRaisesRegex(preflight.Rejected, "baseline"):
            check(index)

    def test_malformed_duplicate_constant_and_oversized_input(self):
        for payload in (
            b'{"schema_version":1,"schema_version":1}',
            b'{"schema_version":NaN}', b"\xff", b"{",
            b" " * (preflight.MAX_BYTES + 1), b"[" * 4000 + b"]" * 4000,
        ):
            with self.subTest(size=len(payload)):
                with self.assertRaises(preflight.Rejected):
                    preflight.validate(payload)

    def test_cli_does_not_echo_sensitive_shape_error_or_values(self):
        index = preflight.template()
        lane = filled_lane(index, "pm55_query")
        lane["people"]["technical_reviewer"] = "fixture-sensitive-user@example.invalid"
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "index.json"
            file.write_text(json.dumps(index), encoding="utf-8")
            run = subprocess.run([sys.executable, "-B", str(SCRIPT), "--index", str(file)],
                                 capture_output=True, text=True, timeout=5)
        self.assertEqual(1, run.returncode)
        self.assertEqual("", run.stdout)
        self.assertIn("opaque reference", run.stderr)
        self.assertNotIn("fixture-sensitive-user", run.stderr)

    def test_fifo_rejected_without_waiting_for_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "fifo"
            os.mkfifo(fifo)
            run = subprocess.run([sys.executable, "-B", str(SCRIPT), "--index", str(fifo)],
                                 capture_output=True, text=True, timeout=5)
        self.assertEqual(1, run.returncode)
        self.assertIn("regular file", run.stderr)

    def test_cli_template_returns_pristine_schema(self):
        run = subprocess.run([sys.executable, "-B", str(SCRIPT), "--template"],
                             capture_output=True, text=True, timeout=5)
        self.assertEqual(0, run.returncode)
        self.assertEqual("", run.stderr)
        self.assertEqual(preflight.template(), json.loads(run.stdout))


if __name__ == "__main__":
    unittest.main()
