"""Offline shape checks only; the index below points to no real records."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/dev/stage03a-pm04-signoff-preflight.py"
DRAFT = ROOT / "qa/fixtures/stage03a_pm04_role_slots.json"
SPEC = importlib.util.spec_from_file_location("pm04_signoff_preflight", SCRIPT)
PREFLIGHT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PREFLIGHT)


def raw(index):
    return json.dumps(index).encode("utf-8")


def record(n):
    return f"PM04-PRIVATE-RECORD-{n:032x}"


def example():
    index = PREFLIGHT.template()
    index["natural_person_aliases"] = {
        key: f"PM04-PRIVATE-PERSON-{n:032x}"
        for n, key in enumerate(index["natural_person_aliases"], start=1)
    }
    index["record_refs"] = {key: record(n) for n, key in enumerate(index["record_refs"], start=1)}
    index["approver_candidate_template"] = "R11"
    index["company_master_has_separate_maintainer"] = False
    return index


def cli(*args):
    return subprocess.run([sys.executable, "-B", str(SCRIPT), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False, timeout=5)


class Pm04SignoffPreflightTest(unittest.TestCase):
    def test_status_reports_all_missing_fields_and_conditional_confirmation(self):
        index = example()
        index["natural_person_aliases"]["organization_data_owner"] = None
        index["record_refs"]["exact_request_and_decision_record_ref"] = None
        index["company_master_has_separate_maintainer"] = True
        status = PREFLIGHT.review_status(raw(index))
        self.assertEqual("NEEDS_INPUT", status["status"])
        self.assertEqual([
            "natural_person_aliases.organization_data_owner",
            "record_refs.exact_request_and_decision_record_ref",
            "company_master_ownership_confirmation_ref",
        ], status["missing"])
        for field in ("references_resolved", "authorization_granted", "qa_updated"):
            self.assertIs(status[field], False)

    def test_status_still_rejects_invalid_or_conflicting_populated_fields(self):
        index = PREFLIGHT.template()
        index["record_refs"]["pilot_company_ref"] = "private-fixture-value"
        with self.assertRaisesRegex(PREFLIGHT.Rejected, "opaque private record reference required"):
            PREFLIGHT.review_status(raw(index))
        index["record_refs"]["pilot_company_ref"] = None
        people = index["natural_person_aliases"]
        reviewer = example()["natural_person_aliases"]["technical_reviewer"]
        people["configuration_executor"] = reviewer
        people["technical_reviewer"] = reviewer
        with self.assertRaisesRegex(PREFLIGHT.Rejected, "technical reviewer must differ"):
            PREFLIGHT.review_status(raw(index))

    def test_status_cli_distinguishes_partial_from_ready_without_echoing_references(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "index.json"
            index = example()
            reference = index["record_refs"]["pilot_company_ref"]
            path.write_bytes(raw(index))
            result = cli("--status", str(path))
            self.assertEqual((0, ""), (result.returncode, result.stderr))
            self.assertEqual("READY_FOR_HUMAN_REVIEW", json.loads(result.stdout)["status"])
            self.assertNotIn(reference, result.stdout)

            index["record_refs"]["pilot_tenant_ref"] = None
            path.write_bytes(raw(index))
            incomplete = cli("--status", str(path))
            self.assertEqual((1, ""), (incomplete.returncode, incomplete.stderr))
            self.assertEqual(["record_refs.pilot_tenant_ref"], json.loads(incomplete.stdout)["missing"])
            self.assertNotIn(reference, incomplete.stdout)
        self.assertEqual(2, cli("--status", "--template").returncode)

    def reject_updates(self, updates, reason):
        for path, value in updates:
            with self.subTest(path=path):
                index = example()
                target = index
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = value
                with self.assertRaisesRegex(PREFLIGHT.Rejected, reason):
                    PREFLIGHT.validate_preflight(raw(index))

    def test_complete_opaque_index_is_only_ready_for_review(self):
        for candidate in ("R11", "R02", "R03"):
            with self.subTest(candidate=candidate):
                index = example()
                index["approver_candidate_template"] = candidate
                # The packet does not forbid the requester from being the beneficiary.
                people = index["natural_person_aliases"]
                people["grant_requester"] = people["grant_beneficiary"]
                self.assertEqual("READY_FOR_HUMAN_REVIEW", PREFLIGHT.validate_preflight(raw(index)))
                index["record_refs"]["approver_separate_written_authority_and_validity_ref"] = None
                with self.assertRaisesRegex(PREFLIGHT.Rejected, "separate_written_authority"):
                    PREFLIGHT.validate_preflight(raw(index))

    def test_reuses_the_pinned_synthetic_scope_but_rejects_the_draft_as_input(self):
        draft = json.loads(DRAFT.read_bytes())
        index = example()
        self.assertEqual(index["pilot"], {key: draft["pilot"][key] for key in index["pilot"]})
        with self.assertRaises(PREFLIGHT.Rejected):
            PREFLIGHT.validate_preflight(DRAFT.read_bytes())
        with TemporaryDirectory() as directory:
            base = Path(directory) / DRAFT.stem
            base.with_suffix(".py").write_bytes(DRAFT.with_suffix(".py").read_bytes())
            draft["state"]["route"] = "ENABLED"
            base.with_suffix(".json").write_bytes(raw(draft))
            with patch.object(PREFLIGHT, "SYNTHETIC", base):
                with self.assertRaisesRegex(PREFLIGHT.Rejected, "pinned synthetic policy unavailable or invalid"):
                    PREFLIGHT.validate_preflight(raw(index))

    def test_rejects_scope_and_fail_closed_condition_drift(self):
        pilot = example()["pilot"]
        self.reject_updates([
            (("pilot", "pm"), "PM-05"),
            (("pilot", "method"), "POST"),
            (("pilot", "path"), "/api/v1/people"),
            (("pilot", "target_action"), "org.update"),
            (("pilot", "target_action"), "org.export"),
            (("pilot", "scope"), "S4"),
            (("pilot", "resource_kinds"), ["COMPANY", "DEPARTMENT", "PERSON"]),
            (("pilot", "projected_fields"), ["kind", "id", "name", "code", "parentId"]),
            (("pilot", "root_scope"), True),
            (("pilot", "cross_company"), True),
            (("pilot", "missing_or_outside_conditions"), "ALLOW"),
        ], "exact same-company")
        self.reject_updates([
            (("pilot", "required_conditions"), [c for c in pilot["required_conditions"] if c != condition])
            for condition in pilot["required_conditions"]
        ], "exact same-company")
        refs = example()["record_refs"]
        self.reject_updates([
            (("record_refs", "pilot_company_ref"), [refs["pilot_company_ref"], record(99)]),
            (("record_refs", "pilot_tenant_ref"), "*"),
        ], "opaque private record reference")
        self.reject_updates([(("record_refs", "pilot_company_ref"), refs["pilot_tenant_ref"])],
                            "separate opaque references")

    def test_rejects_each_required_natural_person_conflict_and_unknown_roles(self):
        people = example()["natural_person_aliases"]
        self.reject_updates([
            (("natural_person_aliases", "independent_permission_approver"), people[role])
            for role in ("organization_data_owner", "grant_requester", "grant_beneficiary", "configuration_executor")
        ], "permission approver must differ")
        self.reject_updates([(("natural_person_aliases", "technical_reviewer"), people["configuration_executor"])],
                            "technical reviewer must differ")
        self.reject_updates([(("approver_candidate_template",), "CONVERSATION_ADMIN")], "candidate template")
        self.reject_updates([(("natural_person_aliases", "database_admin"), people["configuration_executor"])],
                            "natural-person slots")

    def test_requires_all_slots_and_separate_company_master_confirmation_if_applicable(self):
        for block in ("record_refs", "natural_person_aliases"):
            for key in example()[block]:
                with self.subTest(block=block, omitted=key):
                    index = example()
                    del index[block][key]
                    with self.assertRaisesRegex(PREFLIGHT.Rejected, "missing"):
                        PREFLIGHT.validate_preflight(raw(index))
        self.reject_updates([(("company_master_has_separate_maintainer",), True)], "confirmation reference")
        self.reject_updates([(("company_master_has_separate_maintainer",), 0)], "maintainer choice")
        self.reject_updates([(("company_master_ownership_confirmation_ref",), record(99))], "must be null")
        index = example()
        index.update(company_master_has_separate_maintainer=True, company_master_ownership_confirmation_ref=record(99))
        self.assertEqual("READY_FOR_HUMAN_REVIEW", PREFLIGHT.validate_preflight(raw(index)))

    def test_rejects_in_band_content_and_status_claims(self):
        self.reject_updates([
            (("record_refs", "pilot_company_ref"), {"id": "fixture-org-id", "name": "Fixture Corp"}),
            (("record_refs", "pilot_company_ref"), "00000000-0000-4000-8000-000000000000"),
            (("record_refs", "governance_source_and_maintainer_ref"), "https://fixture.invalid/governance"),
            (("record_refs", "directory_role_fixed_entry_and_trust_boundary_ref"), "jdbc:postgresql://fixture.invalid/db"),
            (("record_refs", "complete_applicable_explicit_denials_ref"), "待建立"),
            (("record_refs", "exact_request_and_decision_record_ref"), "APPROVED"),
            (("record_refs", "exact_request_and_decision_record_ref"), record(9) + "\n"),
            (("record_refs", "pilot_tenant_ref"), record(0xABC).upper()),
            (("record_refs", "pilot_tenant_ref"), record(1)[1:]),
        ], "opaque private record reference")
        self.reject_updates([
            (("natural_person_aliases", "organization_data_owner"), "fixture.user@example.invalid"),
            (("natural_person_aliases", "grant_beneficiary"), "SYN-PM04-DATA-OWNER"),
            (("natural_person_aliases", "grant_beneficiary"), record(18)),
        ], "opaque natural-person alias")
        self.reject_updates([
            (("approval",), "APPROVED"), (("route",), "ENABLED"), (("product_qa",), "PASS"),
            (("password",), "test-secret-not-a-credential"), (("organization_name",), "Fixture Corp"),
        ], "unexpected or missing index fields")
        self.reject_updates([(("record_refs", "access_token"), "mock-token-value")], "private record slots")

    def test_rejects_ambiguous_or_malformed_json(self):
        for payload, reason in (
            (raw(example()).replace(b'"scope": "S2"', b'"scope": "S4", "sco\\u0070e": "S2"'), "duplicate JSON key"),
            (b'{"schema_version":NaN}', "invalid JSON constant"),
            (b'\xff', "invalid UTF-8 JSON"),
            (b"{" , "invalid UTF-8 JSON"),
            # JSON decoder recursion limits differ between Python versions.
            # If decoding succeeds, schema validation must still reject the array.
            (b"[" * 4000 + b"]" * 4000, r"^(invalid UTF-8 JSON|unexpected or missing index fields)$"),
            (b" " * (PREFLIGHT.MAX_BYTES + 1), "exceeds 8 KiB"),
            (b"[]", "index fields"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(PREFLIGHT.Rejected, reason):
                    PREFLIGHT.validate_preflight(payload)
        self.reject_updates([(("schema_version",), True), (("schema_version",), 1.0)], "expected version 1")

    def test_cli_blank_template_success_and_failure_outputs_do_not_echo_inputs(self):
        blank = cli("--template")
        self.assertEqual((0, ""), (blank.returncode, blank.stderr))
        self.assertTrue(all(value is None for value in json.loads(blank.stdout)["record_refs"].values()))
        with self.assertRaises(PREFLIGHT.Rejected):
            PREFLIGHT.validate_preflight(blank.stdout.encode("utf-8"))
        with TemporaryDirectory() as directory:
            marker = "do-not-echo-fixture-private-material"
            path = Path(directory) / f"{marker}.json"
            index = example()
            path.write_bytes(raw(index))
            result = cli(str(path))
            self.assertEqual((0, "READY_FOR_HUMAN_REVIEW\n", ""),
                             (result.returncode, result.stdout, result.stderr))
            path.write_bytes(raw(dict(index, **{marker: marker})))
            for rejected, exit_code in ((cli(str(path)), 1), (cli(str(path.with_suffix(".absent"))), 1),
                                        (cli("--template", str(path)), 2), (cli(f"--{marker}"), 2), (cli(), 2)):
                self.assertEqual((exit_code, ""), (rejected.returncode, rejected.stdout))
                self.assertNotIn(marker, rejected.stderr)
                self.assertNotIn("Traceback", rejected.stderr)
                self.assertNotIn("READY_FOR_HUMAN_REVIEW", rejected.stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "requires nonblocking FIFOs")
    def test_cli_rejects_fifo_without_a_writer(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "do-not-echo-fifo-name"
            os.mkfifo(path)
            result = cli(str(path))
            self.assertEqual((1, ""), (result.returncode, result.stdout))
            self.assertIn("input must be a regular file", result.stderr)
            self.assertNotIn(path.name, result.stderr)
