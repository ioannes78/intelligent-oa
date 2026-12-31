"""Validate the fixed PM-04 synthetic role-holder draft, never a real appointment or grant.

This QA-only check reads JSON and returns no configuration, identity, or authority.
Only the pinned placeholder slots and inactive state are accepted. It does not
validate the truth of business evidence, evaluate a request, or wire a runtime.
"""

import json


class Rejected(ValueError):
    """Fixed messages; never include submitted fields or values."""


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Rejected("duplicate JSON key")
    return result


def _object(value, keys, reason):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise Rejected(reason)
    return value


def _expect(value, expected, reason):
    _object(value, expected, reason)
    for key, required in expected.items():
        if type(value[key]) is not type(required) or value[key] != required:
            raise Rejected(reason)


def validate_role_slots(raw):
    """Check a bounded byte document. Success implies only a valid synthetic draft."""
    if len(raw) > 8192:
        raise Rejected("draft exceeds 8 KiB")
    try:
        draft = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise Rejected("invalid UTF-8 JSON") from exc
    except ValueError as exc:
        if isinstance(exc, Rejected):
            raise
        raise Rejected("invalid JSON value") from exc

    _object(draft, {"schema_version", "mode", "state", "pilot", "role_holder_slots", "separation_of_duties"},
            "unexpected draft fields")
    if (type(draft["schema_version"]) is not int or draft["schema_version"] != 1
            or draft["mode"] != "SYNTHETIC_ONLY_DRAFT"):
        raise Rejected("expected version 1 synthetic-only draft")
    _expect(draft["state"], {
        "enterprise_assignments": "UNASSIGNED",
        "authoritative_inputs": "UNVERIFIED",
        "acl": "UNCHANGED",
        "route": "DEFAULT_OFF",
        "product_acceptance": "NOT-RUN",
    }, "draft cannot record real assignments, approvals, activation, or acceptance")
    _expect(draft["pilot"], {
        "pm": "PM-04",
        "method": "GET",
        "path": "/api/v1/orgs",
        "target_action": "org.read",
        "scope": "S2",
        "tenant_slot": "SYN-PM04-TENANT-A",
        "company_slot": "SYN-PM04-COMPANY-A",
        "purpose": "SYNTHETIC_ORG_DIRECTORY_REVIEW",
        "resource_kinds": ["COMPANY", "DEPARTMENT"],
        "projected_fields": ["kind", "id", "name"],
        "required_conditions": [
            "trusted_current_human_appointment_and_active_session",
            "same_tenant_and_selected_appointment_company",
            "current_account_and_tenant_epochs",
            "single_current_immutable_publication_and_independent_approval_for_whole_slice",
            "exact_resource_membership_and_authoritative_field_classification",
            "current_grant_in_half_open_window_and_not_revoked",
            "complete_current_explicit_denials_with_priority",
            "reauthorize_continuations_and_reject_stale_cursors",
        ],
        "missing_or_outside_conditions": "DENY",
    }, "pilot must remain the exact same-company org.read projection and conditions")

    roles = _object(draft["role_holder_slots"], {"organization_data_owner", "independent_permission_approver"},
                    "exactly two distinct synthetic holder slots are required")
    _expect(roles["organization_data_owner"], {
        "natural_person_slot": "SYN-PM04-DATA-OWNER",
        "responsibility": "HR_OR_ADMIN_CONFIRM_ORGANIZATION_SOURCE_AND_FACTS_ONLY",
        "authoritative_org_source_ref": None,
    }, "data owner is a source-confirmation slot without a verified source")
    _expect(roles["independent_permission_approver"], {
        "natural_person_slot": "SYN-PM04-PERMISSION-APPROVER",
        "responsibility": "REVIEW_EXACT_PILOT_PERMISSION_ONLY_IF_SEPARATELY_AUTHORIZED",
        "candidate_template": "R11",
        "separate_written_authorization_ref": None,
        "governed_permission_source_ref": None,
    }, "approver is a separate R11 candidate slot without business authority")
    _expect(draft["separation_of_duties"], {
        "compare_by": "NATURAL_PERSON",
        "approver_distinct_from": ["organization_data_owner", "grant_requester", "grant_beneficiary", "configuration_executor"],
        "conversation_admin_implies_business_authority": False,
    }, "approval must be independent and never inferred from conversation administration")
