#!/usr/bin/env python3
"""Check the sanitized index for the PM-04 signoff packet, offline.

A successful check means ready for human review of the private records, not
verified evidence, an appointment, an approval, activation, or product acceptance.
Never submit real identifiers, data, credentials, connection details or logs.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys


ROOT = Path(__file__).resolve().parents[2]
SYNTHETIC = ROOT / "qa/fixtures/stage03a_pm04_role_slots"
MAX_BYTES = 8192
RECORD = re.compile(r"PM04-PRIVATE-RECORD-[0-9a-f]{32}")
PERSON = re.compile(r"PM04-PRIVATE-PERSON-[0-9a-f]{32}")
READY = "READY_FOR_HUMAN_REVIEW"

# Index the private fill-ins in docs/stage03/03a-pm04-signoff-packet.md, not
# facts, role mappings, ACLs, test results or configuration. One record may cover
# multiple entries; humans review the actual contents in the private channel.
RECORD_FIELDS = (
    "data_owner_appointment_and_fact_confirmation_ref",
    "organization_source_maintenance_and_lifecycle_ref",
    "approver_separate_written_authority_and_validity_ref",
    "exact_request_and_decision_record_ref",
    "natural_person_separation_review_ref",
    "pilot_tenant_ref",
    "pilot_company_ref",
    "beneficiary_current_appointment_ref",
    "exact_object_scope_ref",
    "governance_source_and_maintainer_ref",
    "current_immutable_publication_and_independent_approval_ref",
    "object_ownership_and_field_classification_revision_ref",
    "current_grant_and_half_open_window_ref",
    "disable_revocation_and_dual_epoch_source_ref",
    "complete_applicable_explicit_denials_ref",
    "directory_role_fixed_entry_and_trust_boundary_ref",
    "configuration_acl_attachment_rollback_and_independent_review_ref",
    "transaction_fence_and_invalidation_review_ref",
)
PERSON_FIELDS = (
    "organization_data_owner",
    "independent_permission_approver",
    "grant_requester",
    "grant_beneficiary",
    "configuration_executor",
    "technical_reviewer",
)


class Rejected(ValueError):
    """Only fixed, non-input diagnostics may be shown to the caller."""


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise Rejected("duplicate JSON key")
    return obj


def _bad_constant(_):
    raise Rejected("invalid JSON constant")


def _decode(raw):
    if len(raw) > MAX_BYTES:
        raise Rejected("input exceeds 8 KiB")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_bad_constant)
    except Rejected:
        raise
    except (ValueError, RecursionError):
        raise Rejected("invalid UTF-8 JSON") from None


def _read_bounded(path):
    # Opening a FIFO without a writer must never block preflight.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise Rejected("input must be a regular file")
        return file.read(MAX_BYTES + 1)


def _synthetic_policy():
    """Reuse the pinned synthetic checker; never accept a caller-supplied policy."""
    try:
        spec = importlib.util.spec_from_file_location("pm04_role_slots", SYNTHETIC.with_suffix(".py"))
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        raw = _read_bounded(SYNTHETIC.with_suffix(".json"))
        checker.validate_role_slots(raw)
        draft = _decode(raw)
        pilot = draft["pilot"]
        scope = {key: pilot[key] for key in (
            "pm", "method", "path", "target_action", "scope", "resource_kinds",
            "projected_fields", "required_conditions", "missing_or_outside_conditions",
        )}
        distinct_from = draft["separation_of_duties"]["approver_distinct_from"]
        candidate = draft["role_holder_slots"]["independent_permission_approver"]["candidate_template"]
    except (OSError, ImportError, ValueError, KeyError, SyntaxError):
        raise Rejected("pinned synthetic policy unavailable or invalid") from None
    return scope, distinct_from, candidate


def _template(scope):
    return {
        "schema_version": 1,
        "mode": "SANITIZED_SIGNOFF_PREFLIGHT",
        "pilot": scope,
        "natural_person_aliases": dict.fromkeys(PERSON_FIELDS),
        "approver_candidate_template": None,
        "company_master_has_separate_maintainer": None,
        "company_master_ownership_confirmation_ref": None,
        "record_refs": dict.fromkeys(RECORD_FIELDS),
    }


def template():
    """Incomplete blank index; it cannot pass validation until filled."""
    scope, _, _ = _synthetic_policy()
    return _template(scope)


def _object(value, keys, message):
    if not isinstance(value, dict) or value.keys() != set(keys):
        raise Rejected(message)


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate_preflight(raw):
    """Check only bounded JSON structure, textual alias conflicts and scope."""
    _check_index(raw, allow_missing=False)
    return READY


def review_status(raw):
    """Report only fixed field names for unresolved items in a partial index."""
    missing = _check_index(raw, allow_missing=True)
    return {
        "status": "NEEDS_INPUT" if missing else READY,
        "missing": missing,
        "references_resolved": False,
        "authorization_granted": False,
        "qa_updated": False,
    }


def _check_index(raw, *, allow_missing):
    missing = []

    def required(value, valid, field, rejection):
        if allow_missing and value is None:
            missing.append(field)
        elif not valid(value):
            raise Rejected(rejection)

    index = _decode(raw)
    scope, distinct_from, candidate = _synthetic_policy()
    _object(index, _template(scope), "unexpected or missing index fields")
    if (type(index["schema_version"]) is not int or index["schema_version"] != 1
            or index["mode"] != "SANITIZED_SIGNOFF_PREFLIGHT"):
        raise Rejected("expected version 1 sanitized signoff index")
    if index["pilot"] != scope:
        raise Rejected("pilot must be the exact same-company PM-04 org.read slice")

    # The packet permits R02/R03 only with separate authority; even R11 does
    # not grant anything. A shaped reference is not proof of that authority.
    required(index["approver_candidate_template"], lambda value: value in (candidate, "R02", "R03"),
             "approver_candidate_template", "expected a permitted approver candidate template")
    aliases = index["natural_person_aliases"]
    _object(aliases, PERSON_FIELDS, "unexpected or missing natural-person slots")
    for role in PERSON_FIELDS:
        required(aliases[role], lambda value: _matches(PERSON, value),
                 f"natural_person_aliases.{role}", f"opaque natural-person alias required for {role}")
    approver = aliases["independent_permission_approver"]
    if approver is not None and any(approver == aliases[role] for role in distinct_from):
        raise Rejected("permission approver must differ from owner, requester, beneficiary and executor")
    executor = aliases["configuration_executor"]
    if executor is not None and executor == aliases["technical_reviewer"]:
        raise Rejected("technical reviewer must differ from configuration executor")

    refs = index["record_refs"]
    _object(refs, RECORD_FIELDS, "unexpected or missing private record slots")
    for field in RECORD_FIELDS:
        required(refs[field], lambda value: _matches(RECORD, value),
                 f"record_refs.{field}", f"opaque private record reference required for {field}")
    if refs["pilot_tenant_ref"] is not None and refs["pilot_tenant_ref"] == refs["pilot_company_ref"]:
        raise Rejected("pilot tenant and company require separate opaque references")
    separate = index["company_master_has_separate_maintainer"]
    confirmation = index["company_master_ownership_confirmation_ref"]
    required(separate, lambda value: type(value) is bool,
             "company_master_has_separate_maintainer", "explicit company-master maintainer choice required")
    if separate is True:
        required(confirmation, lambda value: _matches(RECORD, value),
                 "company_master_ownership_confirmation_ref",
                 "separate company-master maintainer requires an opaque confirmation reference")
    elif confirmation is not None:
        raise Rejected("company-master confirmation must be null without a separate maintainer")
    return missing


class _Parser(argparse.ArgumentParser):
    def error(self, _):
        # argparse's default diagnostics may echo user-supplied paths/options.
        self.exit(2, "Specify --template or one sanitized JSON input file, optionally with --status (see --help).\n")


def main():
    cli = _Parser(description=__doc__, epilog=(
        "Use a private local directory. Mint random aliases and record references; never encode or reuse real values. "
        "Assign the same alias to the same natural person across roles in the private index. "
        "Use PM04-PRIVATE-PERSON- or PM04-PRIVATE-RECORD- followed by 32 lowercase hex digits. "
        "References are not resolved. Exit 0 on template output or readiness for human review; "
        "1 on rejected input or an incomplete status report and 2 on usage errors."
    ))
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--template", action="store_true", help="emit a blank, intentionally incomplete index")
    mode.add_argument("input", nargs="?", type=Path, help="read a local regular JSON file (maximum 8 KiB)")
    cli.add_argument("--status", action="store_true", help="report missing fields as JSON; valid incomplete input exits 1")
    args = cli.parse_args()
    if args.status and args.template:
        cli.error(None)
    try:
        if args.template:
            print(json.dumps(template(), indent=2))
        elif args.status:
            result = review_status(_read_bounded(args.input))
            print(json.dumps(result, indent=2))
            return 1 if result["missing"] else 0
        else:
            print(validate_preflight(_read_bounded(args.input)))
    except Rejected as exc:
        print(f"PM-04 signoff preflight rejected: {exc}.", file=sys.stderr)
        return 1
    except OSError:
        print("PM-04 signoff preflight rejected: unable to read input.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
