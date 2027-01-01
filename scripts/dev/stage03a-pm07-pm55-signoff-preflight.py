#!/usr/bin/env python3
"""Check an opaque, sanitized PM-07 / PM-55 review index offline."""

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


BASELINE = "60e86fdacdc109eb893b8166f0898f3740f53796"
MAX_BYTES = 24 * 1024
REF = re.compile(r"PM(?:07|55)-PRIVATE-RECORD-[0-9a-f]{32}")
PERSON = re.compile(r"PM(?:07|55)-PRIVATE-PERSON-[0-9a-f]{32}")

COMMON_REFS = (
    "decision_and_scope", "tenant", "pilot_company", "current_appointment_and_object_scope",
    "authority_source_and_maintenance", "published_scope_revision_and_effective_window",
    "independent_business_permission_approval_and_authority",
    "complete_denials_and_revocation", "runtime_role_and_rollback_review",
)
COMMON_PEOPLE = ("business_permission_approver", "configuration_executor", "technical_reviewer")
DECISION_PEOPLE = ("requester", "beneficiary", "decision_actor", "delegation_approver")
EXPORT_PEOPLE = ("requester", "export_approver")

DECISION_REFS = (
    "upstream_request_and_immutable_proposal",
    "decision_authority_and_bound_delegation",
    "reason_and_current_history_visibility",
    "append_once_receipt_and_audit_transaction_review",
)
QUERY_REFS = (
    "whole_slice_r19_read_and_field_classification",
    "utc_window_and_continuation_authorization",
)
EXPORT_REFS = (
    "r19_audit_read_authority", "r19_audit_export_authority",
    "independent_export_approval_and_approver_qualification",
    "approval_binding_and_original_job_visibility",
)
PHASE_REFS = {
    "queue": ("v013_receipt_v014_audit_same_transaction",),
    "generate": (
        "committed_queue_and_audit_match", "service_identity_and_exclusive_attempt",
        "human_service_intersection_and_deadline", "generation_destination_and_retention",
        "independent_generation_audit",
    ),
    "download": (
        "verified_generated_artifact_and_expiry", "download_reauthorization_and_revocation",
        "controlled_recipient_and_delivery", "independent_download_audit_and_retention",
    ),
}
HISTORY_REFS = (
    "governed_v011_history", "original_proposal_resource_company",
    "execution_receipt_and_committed_audit",
)
SLICES = {
    "pm07_approve": {"method": "POST", "path": "/api/v1/grant-requests/{id}/approve",
                     "action": "grant.approve"},
    "pm07_reject": {"method": "POST", "path": "/api/v1/grant-requests/{id}/reject",
                    "action": "grant.reject"},
    "pm55_query": {"method": "GET", "path": "/api/v1/audit", "action": "audit.read",
                   "role": "R19", "projection": ["id", "action", "outcome", "occurredAt"],
                   "window": "UTC_HALF_OPEN_MAX_31_DAYS"},
    "pm55_export_queue": {"method": "POST", "path": "/api/v1/audit/exports",
                          "action": "audit.export", "phase": "queue", "role": "R19",
                          "required_actions": ["audit.read", "audit.export"]},
    "pm55_export_generate": {"action": "audit.export", "phase": "generate", "role": "R19",
                             "required_actions": ["audit.read", "audit.export"]},
    "pm55_export_download": {"action": "audit.export", "phase": "download", "role": "R19",
                             "required_actions": ["audit.read", "audit.export"]},
}
SOURCE_STAGES = {
    "pm07_decision_journal_and_proposal": (
        "db/oa/V008__stage03a_grant_approval_journal.sql",
        "db/oa/V009__stage03a_versioned_grant_facts.sql",
        "apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/GrantReviewDecisionTransaction.java",
    ),
    "pm55_v011_producer_and_v012_projection": (
        "db/oa/V010__stage03a_grant_execution_receipts.sql",
        "db/oa/V011__stage03a_grant_execution_audit.sql",
        "db/oa/V012__stage03a_audit_grant_read_projection.sql",
        "apps/oa-server/oa-authorization/src/main/java/internal/intelligentoa/authorization/JdbcGrantExecutionAudit.java",
        "apps/oa-server/oa-bootstrap/src/main/java/internal/intelligentoa/bootstrap/pm01/Pm55AuditReadController.java",
    ),
    "pm55_queue_and_attempt_prerequisites": (
        "db/oa/V013__stage03a_audit_export_queue.sql",
        "db/oa/V014__stage03a_audit_export_queued_audit.sql",
        "db/oa/V015__stage03a_audit_export_queue_proof.sql",
        "db/oa/V016__stage03a_audit_export_attempt.sql",
        "apps/oa-server/oa-audit/src/main/java/internal/intelligentoa/audit/AuditExportExecution.java",
    ),
}


class Rejected(ValueError):
    """A bounded diagnostic referring only to schema-controlled labels."""


def _lists(key):
    if key.startswith("pm07"):
        return COMMON_PEOPLE + DECISION_PEOPLE, COMMON_REFS + DECISION_REFS
    if key == "pm55_query":
        return COMMON_PEOPLE, COMMON_REFS + QUERY_REFS
    return COMMON_PEOPLE + EXPORT_PEOPLE, COMMON_REFS + EXPORT_REFS + PHASE_REFS[SLICES[key]["phase"]]


def _requires_history(key):
    return key in {"pm55_query", "pm55_export_generate"}


def template():
    lanes = {}
    for key, scope in SLICES.items():
        people, refs = _lists(key)
        lane = {
            "scope": {"authorization_scope": "S2_CURRENT_COMPANY", **deepcopy(scope)},
            "submission": "PENDING",
            "people": dict.fromkeys(people),
            "record_refs": dict.fromkeys(refs),
        }
        if key.startswith("pm07"):
            lane["reviewer_template"] = None
            lane["proposed_operation"] = None
        if _requires_history(key):
            lane["positive_case_history"] = {
                "migration": "V011", "stream": "grant-execution-v1", "outcome": "ALLOW",
                "execution_action": None, "record_refs": dict.fromkeys(HISTORY_REFS),
            }
        lanes[key] = lane
    return {"schema_version": 1, "baseline_commit": BASELINE, "lanes": lanes}


def _keys(value, shape, label):
    if not isinstance(value, dict) or value.keys() != shape.keys():
        raise Rejected(f"{label} has missing or unexpected fields")


def _check_opaque(values, shape, pattern, label, missing):
    _keys(values, shape, label)
    for key, value in values.items():
        if value is None:
            missing.append(f"{label}.{key}")
        elif not isinstance(value, str) or not pattern.fullmatch(value):
            raise Rejected(f"{label}.{key} requires an opaque reference")


def _separate(mapping, source, others):
    value = mapping[source]
    if value is not None and any(value == mapping[key] for key in others):
        raise Rejected(f"{source} conflicts with required natural-person separation")


def _choice(value, permitted, label, missing):
    if value is None:
        missing.append(label)
    elif not isinstance(value, str) or value not in permitted:
        raise Rejected(f"{label} outside supported scope")


def _lane(key, row, shape):
    _keys(row, shape, key)
    if row["scope"] != shape["scope"]:
        raise Rejected(f"{key} must keep its fixed scope")
    if row["submission"] not in ("PENDING", "FOR_HUMAN_REVIEW", "DEFERRED"):
        raise Rejected(f"{key} has an unsupported submission status")
    missing = []
    people = row["people"]
    refs = row["record_refs"]
    _check_opaque(people, shape["people"], PERSON, "people", missing)
    _check_opaque(refs, shape["record_refs"], REF, "record_refs", missing)
    if refs["tenant"] is not None and refs["tenant"] == refs["pilot_company"]:
        raise Rejected("tenant and company require separate opaque references")
    _separate(people, "configuration_executor", ("technical_reviewer",))
    if key.startswith("pm07"):
        _choice(row["reviewer_template"], ("R11", "R02", "R03"), "reviewer_template", missing)
        _choice(row["proposed_operation"], ("grant.activate", "grant.revoke"), "proposed_operation", missing)
        _separate(people, "decision_actor", ("requester", "beneficiary", "delegation_approver"))
    if key.startswith("pm55_export"):
        _separate(people, "requester", ("export_approver",))
    if _requires_history(key):
        history = row["positive_case_history"]
        expected = shape["positive_case_history"]
        _keys(history, expected, "positive_case_history")
        if any(history[field] != expected[field] for field in ("migration", "stream", "outcome")):
            raise Rejected("positive-case history must identify V011 grant-execution-v1 ALLOW provenance")
        _choice(history["execution_action"], ("grant.activate", "grant.revoke"),
                "positive_case_history.execution_action", missing)
        _check_opaque(history["record_refs"], expected["record_refs"], REF,
                      "positive_case_history.record_refs", missing)
    status = "NEEDS_INPUT" if missing else "PENDING"
    if row["submission"] == "DEFERRED":
        status = "DEFERRED"
    elif row["submission"] == "FOR_HUMAN_REVIEW" and not missing:
        status = "READY_FOR_HUMAN_REVIEW"
    return {"status": status, "missing": missing, "runtime_use": False}


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise Rejected("duplicate JSON key")
    return obj


def _forbid_constants(_):
    raise Rejected("unsupported JSON numeric constant")


def validate(raw):
    if len(raw) > MAX_BYTES:
        raise Rejected("index exceeds byte limit")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                           parse_constant=_forbid_constants)
    except Rejected:
        raise
    except (ValueError, RecursionError):
        raise Rejected("invalid index JSON") from None
    shape = template()
    _keys(value, shape, "index")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise Rejected("unsupported index schema")
    if value["baseline_commit"] != BASELINE:
        raise Rejected("baseline commit mismatch")
    _keys(value["lanes"], shape["lanes"], "lanes")
    return {
        "baseline_commit": BASELINE,
        "result_type": "STRUCTURAL_REVIEW_ONLY",
        "lanes": {key: _lane(key, value["lanes"][key], lane) for key, lane in shape["lanes"].items()},
        "references_resolved": False,
        "authorization_granted": False,
        "qa_updated": False,
    }


def _read_index(path):
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Rejected("input must be a regular file")
        return stream.read(MAX_BYTES + 1)


def _git(root, *args):
    try:
        return subprocess.run(
            ["git", "--no-replace-objects", "-C", root, *args],
            check=True, capture_output=True, timeout=5,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise Rejected("pinned local Git source could not be read") from None


def inspect_source(root, baseline=BASELINE):
    """Correlate the reviewed software stages only. Never inspect actual audit rows."""
    root = Path(root).resolve()
    if _git(root, "rev-parse", "--show-toplevel").decode().strip() != str(root):
        raise Rejected("source path must be the checked-out repository root")
    if _git(root, "rev-parse", "HEAD").decode().strip() != baseline:
        raise Rejected("source checkout is not pinned to the reviewed commit")
    stages = {}
    for stage, paths in SOURCE_STAGES.items():
        stages[stage] = []
        for relative in paths:
            expected = _git(root, "show", f"{baseline}:{relative}")
            working = root / relative
            if working.resolve() != working or not working.is_file() or working.stat().st_size != len(expected):
                raise Rejected(f"source drift at {relative}")
            actual = working.read_bytes()
            if actual != expected:
                raise Rejected(f"source drift at {relative}")
            stages[stage].append({"path": relative, "sha256": hashlib.sha256(actual).hexdigest()})
    return {
        "baseline_commit": baseline,
        "result_type": "PINNED_SOFTWARE_SOURCES_ONLY",
        "stages": stages,
        "history_rows_verified": False,
        "business_approval_verified": False,
        "runtime_use": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--template", action="store_true")
    options.add_argument("--index", metavar="PATH")
    options.add_argument("--source-tree", metavar="PATH")
    args = parser.parse_args()
    try:
        if args.template:
            result = template()
        elif args.source_tree is not None:
            result = inspect_source(args.source_tree)
        else:
            result = validate(_read_index(args.index))
    except Rejected as error:
        print(f"Rejected: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("Rejected: input could not be opened", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
