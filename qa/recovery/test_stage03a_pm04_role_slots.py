"""Offline PM-04 draft checks only; no application, database, or IdP is contacted."""

import json
from pathlib import Path
import unittest

from qa.fixtures.stage03a_pm04_role_slots import Rejected, validate_role_slots


ROOT = Path(__file__).resolve().parents[2]
DRAFT = ROOT / "qa/fixtures/stage03a_pm04_role_slots.json"
CONTRACT = ROOT / "contracts/openapi/stage03a-organization-reads.json"
BASELINE = ROOT / "docs/baseline/OA-DD-BL-V1.0"


class Pm04RoleSlotsTest(unittest.TestCase):
    def test_checked_in_draft_has_only_the_two_distinct_unassigned_slots(self):
        raw = DRAFT.read_bytes()
        self.assertIsNone(validate_role_slots(raw))
        data = json.loads(raw)
        owner, approver = (data["role_holder_slots"][key] for key in
                           ("organization_data_owner", "independent_permission_approver"))
        self.assertNotEqual(owner["natural_person_slot"], approver["natural_person_slot"])
        self.assertIsNone(owner["authoritative_org_source_ref"])
        self.assertIsNone(approver["separate_written_authorization_ref"])
        self.assertIsNone(approver["governed_permission_source_ref"])
        self.assertEqual("UNASSIGNED", data["state"]["enterprise_assignments"])
        self.assertEqual("NOT-RUN", data["state"]["product_acceptance"])

    def test_pilot_matches_checked_in_read_contract_and_frozen_action_separation(self):
        data = json.loads(DRAFT.read_bytes())
        pilot = data["pilot"]
        approver = data["role_holder_slots"]["independent_permission_approver"]
        contract = json.loads(CONTRACT.read_bytes())
        entry = contract["components"]["schemas"]["OrgEntry"]
        self.assertEqual(contract["paths"][pilot["path"]][pilot["method"].lower()]["x-oa-action"], pilot["target_action"])
        self.assertEqual(set(entry["required"]), set(pilot["projected_fields"]))
        self.assertEqual(entry["properties"]["kind"]["enum"], pilot["resource_kinds"])

        api = (BASELINE / "DEL-11.md").read_text(encoding="utf-8")
        archived_read, = (row.split("|") for row in api.splitlines() if row.startswith("| PM-04 |"))
        self.assertEqual(f"{pilot['method']} {pilot['path'].removeprefix('/api/v1')}",
                         archived_read[3].split(";", 1)[0].strip())
        self.assertEqual(pilot["target_action"], archived_read[4].split(",", 1)[0].strip())
        matrix = (BASELINE / "DEL-13.md").read_text(encoding="utf-8")
        pm04_roles, = (row.split("|")[3].strip() for row in matrix.splitlines()
                       if row.startswith("| PM-04 | UI-33；org.read,"))
        pm07_roles, = (row.split("|")[3].strip() for row in matrix.splitlines()
                       if row.startswith("| PM-07 | UI-37；grant.approve,"))
        self.assertIn("R02—04", pm04_roles)
        self.assertNotIn(approver["candidate_template"], pm04_roles)
        self.assertTrue(pm07_roles.startswith(approver["candidate_template"] + "独立批准"))

    def reject_updates(self, updates, reason):
        for path, replacement in updates:
            with self.subTest(path=path, replacement=replacement):
                draft = json.loads(DRAFT.read_bytes())
                target = draft
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = replacement
                with self.assertRaisesRegex(Rejected, reason):
                    validate_role_slots(json.dumps(draft).encode("utf-8"))

    def test_rejects_real_mapping_source_claims_and_activation(self):
        owner = ("role_holder_slots", "organization_data_owner")
        approver = ("role_holder_slots", "independent_permission_approver")
        self.reject_updates([
            (("state", "enterprise_assignments"), "ASSIGNED"),
            (("state", "authoritative_inputs"), "VERIFIED"),
            (("state", "acl"), "ACTIVE"),
            (("state", "route"), "ENABLED"),
            (("state", "product_acceptance"), "PASS"),
        ], "draft cannot record real assignments")
        self.reject_updates([
            (owner + ("person_id",), "non-fixture-identifier"),
            (owner + ("natural_person_slot",), "SYN-PM04-UNREVIEWED-REPLACEMENT"),
            (owner + ("authoritative_org_source_ref",), "self-attested-source"),
        ], "data owner is a source-confirmation slot")
        self.reject_updates([
            (approver + ("separate_written_authorization_ref",), "unverified-signoff"),
            (approver + ("governed_permission_source_ref",), "unverified-policy"),
            (approver + ("candidate_template",), "R03"),
            (approver + ("granted_actions",), ["grant.approve", "org.read"]),
        ], "approver is a separate R11 candidate slot")

    def test_rejects_holder_alias_self_approval_executor_and_admin_inference(self):
        self.reject_updates([
            (("role_holder_slots", "independent_permission_approver", "natural_person_slot"), "SYN-PM04-DATA-OWNER"),
        ], "approver is a separate R11 candidate slot")
        self.reject_updates([
            (("role_holder_slots", "configuration_executor"), {}),
            (("role_holder_slots",), {}),
        ], "exactly two distinct synthetic holder slots")
        self.reject_updates([
            (("separation_of_duties", "approver_distinct_from"),
             ["organization_data_owner", "grant_beneficiary", "configuration_executor"]),
            (("separation_of_duties", "approver_distinct_from"),
             ["organization_data_owner", "grant_requester", "configuration_executor"]),
            (("separation_of_duties", "approver_distinct_from"),
             ["organization_data_owner", "grant_requester", "grant_beneficiary"]),
            (("separation_of_duties", "compare_by"), "ACCOUNT"),
            (("separation_of_duties", "conversation_admin_implies_business_authority"), True),
            (("separation_of_duties", "conversation_admin_implies_business_authority"), 0),
        ], "approval must be independent")

    def test_rejects_scope_field_action_or_required_condition_drift(self):
        pilot = json.loads(DRAFT.read_bytes())["pilot"]
        self.reject_updates([
            (("pilot", "scope"), "S4"),
            (("pilot", "target_action"), "person.read"),
            (("pilot", "target_action"), "org.update"),
            (("pilot", "tenant_slot"), "SYN-PM04-TENANT-B"),
            (("pilot", "company_slot"), "SYN-PM04-COMPANY-B"),
            (("pilot", "path"), "/api/v1/people"),
            (("pilot", "resource_kinds"), pilot["resource_kinds"] + ["PERSON"]),
            (("pilot", "projected_fields"), pilot["projected_fields"] + ["parentId"]),
            (("pilot", "missing_or_outside_conditions"), "ALLOW"),
            *((("pilot", "required_conditions"), [value for value in pilot["required_conditions"] if value != condition])
              for condition in pilot["required_conditions"]),
        ], "pilot must remain the exact same-company org.read projection and conditions")

    def test_rejects_duplicate_keys_invalid_json_and_unexpected_input_without_echo(self):
        raw = DRAFT.read_bytes()
        for mutated, reason in (
            (raw.replace(b'"route": "DEFAULT_OFF"', b'"route": "ENABLED", "route": "DEFAULT_OFF"'), "duplicate JSON key"),
            (raw.replace(b'"schema_version": 1', b'"schema_version": true'), "expected version 1 synthetic-only draft"),
            (raw.replace(b'"mode":', b'"unknown-live-value": true, "mode":'), "unexpected draft fields"),
            (b"\xff", "invalid UTF-8 JSON"),
            (b" " * 8193, "draft exceeds 8 KiB"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(Rejected, reason) as rejected:
                    validate_role_slots(mutated)
                self.assertNotIn("unknown-live-value", str(rejected.exception))
