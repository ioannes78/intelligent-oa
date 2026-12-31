#!/usr/bin/env python3
"""Emit a content-addressed plan. Never run SQL, spawn a process or open a connection."""

import argparse
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
OWNER = ("owner",)
RUNTIME = ("oa_runtime",)
BOTH = OWNER + RUNTIME
MAIN = "disposable-main"
DIRECTORY = "oa_stage03a_directory_fixture"

# Tuples: checkpoint, file suffix, direct connection identities, disposable database.
CHECKS = (
    (3, "identity_rls", RUNTIME, MAIN),
    (3, "org_selected_session", OWNER, MAIN),
    (4, "pm01_authority", RUNTIME, MAIN),
    (5, "org_invariants", OWNER, MAIN),
    (5, "directory_projection", ("oa_directory_owner",), DIRECTORY),
    (5, "directory_runtime_acl", RUNTIME, DIRECTORY),
    (6, "org_command_receipts", OWNER, MAIN),
    (7, "org_audit", OWNER, MAIN),
    (8, "grant_approval_journal", OWNER, MAIN),
    (9, "versioned_grant_facts", OWNER, MAIN),
    (10, "grant_execution_receipts", OWNER, MAIN),
    (11, "grant_execution_audit", OWNER, MAIN),
    (12, "audit_grant_read_projection", BOTH, MAIN),
    (13, "audit_export_queue", BOTH, MAIN),
    (14, "audit_export_queued_audit", BOTH, MAIN),
    (15, "audit_export_queue_proof", OWNER, MAIN),
    (16, "audit_export_attempt", BOTH, MAIN),
)
SEEDS = {3: "stage03a_identity", 4: "stage03a_pm01_authority"}


def artifact(root, path):
    if not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"Missing or out-of-tree input: {path.name}")
    return {"path": path.relative_to(root).as_posix(), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def build(root=ROOT):
    migration_root = root / "db/oa"
    migration_files = list(migration_root.glob("V*__*.sql"))
    migrations = {}
    for version in range(1, 17):
        matches = [p for p in migration_files if p.name.startswith(f"V{version:03d}__")]
        if len(matches) != 1:
            raise ValueError(f"Expected exactly one V{version:03d} migration")
        migrations[version] = artifact(root, matches[0])
    if len(migration_files) != len(migrations):
        raise ValueError("Unexpected migration outside V001–V016")
    check_dir = root / "db/verification"
    expected = set(check_dir.glob("stage03a_*.sql"))
    actual = [check_dir / f"stage03a_{name}.sql" for _, name, _, _ in CHECKS]
    if set(actual) != expected or len(set(actual)) != len(actual):
        raise ValueError("Verification inventory differs from planned checks")

    sequences = []
    for database, cutoff, migration_owner in ((MAIN, 16, "owner"), (DIRECTORY, 5, "oa_directory_owner")):
        steps = []
        for version in range(1, cutoff + 1):
            steps.append({"kind": "migration", "version": version, "role": migration_owner,
                          **migrations[version]})
            if database == MAIN and version in SEEDS:
                steps.append({"kind": "seed", "version": version, "role": migration_owner,
                              **artifact(root, root / "qa/fixtures" / f"{SEEDS[version]}.sql")})
            for (checkpoint, name, roles, target), path in zip(CHECKS, actual, strict=True):
                if target == database and checkpoint == version:
                    for role in roles:
                        options = {"oa_directory_fixture": "disposable"} if database == DIRECTORY else {}
                        steps.append({"kind": "verify", "version": version, "role": role, "psql_variables": options,
                                      **artifact(root, path)})
        sequences.append({"database": database, "steps": steps})
    return {"schema": 1, "execution": "NOT-RUN", "requires_explicit_runtime_approval": True,
            "scope": "Synthetic PostgreSQL SQL only; no OA, Keycloak, browser, or Java two-connection fixture",
            "sequences": sequences}


JDBC_TESTS = {
    "OrganizationPolicyFenceLiveTest": (
        "twoBackendsEnforceTheTenantFenceAndReleaseOnCommitOrRollback",
        "busySelectedSessionAbortsOrganizationCommandWithoutCallingAuthorityOrAudit",
    ),
    "Pm01PoolLiveTest": ("pooledPhysicalConnectionKeepsTenantBindingLocalAcrossCommitAndRollback",),
}


def jdbc_build(root=ROOT):
    """Describe only the approved-input contract; never create a DB or start a fixture."""
    migrations = {s["version"]: s for s in build(root)["sequences"][0]["steps"] if s["kind"] == "migration"}
    tests = root / "apps/oa-server/oa-bootstrap/src/test/java/internal/intelligentoa/bootstrap"
    sequences = []
    for name, owner, role, version, fixture, prefix in (
        ("oa_stage03a_fence_fixture", "oa_fence_owner", "oa_fence_owner", 7,
         "OrganizationPolicyFenceLiveTest", "FENCE"),
        ("oa_stage03a_pool_fixture", "oa_pool_fixture_owner", "oa_runtime", 3,
         "pm01/Pm01PoolLiveTest", "POOL"),
    ):
        steps = [dict(migrations[i], role=owner) for i in range(1, version + 1)]
        if prefix == "POOL":
            steps.append({"kind": "seed", "version": 3, "role": owner,
                          **artifact(root, root / "qa/fixtures/stage03a_identity.sql")})
        test_class = fixture.rsplit("/", 1)[-1]
        methods = JDBC_TESTS[test_class]
        steps.append({"kind": "verify-jdbc", "version": version, "role": role,
                      "test_class": test_class, "expected_tests": len(methods), "test_methods": methods,
                      "activation": {f"OA_STAGE03A_RUN_{prefix}_FIXTURE": "disposable-loopback"},
                      "port_variable": f"OA_STAGE03A_{prefix}_PORT",
                      "credential_variable": f"OA_STAGE03A_{prefix}_PASSWORD",
                      **artifact(root, tests / f"{fixture}.java")})
        sequences.append({"database": name, "steps": steps})
    return {"schema": 1, "execution": "NOT-RUN", "requires_explicit_runtime_approval": True,
            "scope": "Disposable PostgreSQL JDBC only; no OA, Keycloak, browser, or Worker",
            "connection": {"host": "127.0.0.1", "port": "approved non-default port"},
            "sequences": sequences}


def verify_sql_result(result, root=ROOT):
    """Check submitted evidence against the current inputs, not the truth of the report itself."""
    expected = []
    for sequence in build(root)["sequences"]:
        database = sequence["database"]
        for i, step in enumerate(sequence["steps"], 1):
            expected.append(dict(step, database=database, id=f"{database}-{i:02}", status="PASS", exit_code=0))
    if (not isinstance(result, dict) or result.get("postgresql") != "17.12"
            or result.get("transport") != "private Unix socket only" or result.get("cleanup") != "PASS"
            or "error" in result or "cleanup_error" in result):
        raise ValueError("Result does not record the expected version, scope and cleanup")
    actual = result.get("checks")
    if not isinstance(actual, list) or len(actual) != len(expected):
        raise ValueError("Result does not contain all planned steps")
    for step, observed in zip(expected, actual, strict=True):
        # JSON booleans must not stand in for numeric evidence fields.
        if not isinstance(observed, dict) or any(type(observed.get(k)) is not type(v) or observed[k] != v
                                                 for k, v in step.items()):
            raise ValueError(f"Result differs at {step['id']}")
    return {"check": "MATCH", "steps": len(expected), "scope": "Plan/input/evidence consistency only"}


def verify_jdbc_reports(directory, root=ROOT):
    """Count only the exact named cases with no skipped/failed cases; excludes provenance."""
    prefix = "internal.intelligentoa.bootstrap."
    result = []
    for sequence in jdbc_build(root)["sequences"]:
        step = sequence["steps"][-1]
        class_name = prefix + ("pm01." if step["test_class"] == "Pm01PoolLiveTest" else "") + step["test_class"]
        path = directory / f"TEST-{class_name}.xml"
        with path.open("rb") as xml:
            raw = xml.read(1_048_577)
        if len(raw) > 1_048_576:
            raise ValueError("JDBC report too large")
        text = raw.decode("utf-8")
        if "\x00" in text or "<!DOCTYPE" in text or "<!ENTITY" in text:
            raise ValueError("Unexpected JDBC report format")
        suite = ET.fromstring(text)
        counts = {"tests": str(step["expected_tests"]), "failures": "0", "errors": "0", "skipped": "0"}
        methods = [case.get("name") for case in suite.findall("testcase")
                   if case.get("classname") == class_name and all(child.tag in {"system-out", "system-err"} for child in case)]
        if (suite.tag != "testsuite" or suite.get("name") != class_name
                or any(suite.get(k) != v for k, v in counts.items())
                or len(suite.findall("testcase")) != step["expected_tests"]
                or set(methods) != set(step["test_methods"])):
            raise ValueError(f"Missing, skipped, or failing cases for {step['test_class']}")
        result.append({"class": class_name, "cases": len(methods), "report_sha256": hashlib.sha256(raw).hexdigest()})
    return {"check": "MATCH", "suites": result, "scope": "JUnit report consistency only; not runtime provenance"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--jdbc", action="store_true", help="emit the separate loopback plan; do not run it")
    group.add_argument("--check-sql-result", type=Path, help="compare a private SQL report with the current SQL inputs")
    group.add_argument("--check-jdbc-reports", type=Path, help="validate the two JDBC Surefire reports from a private directory")
    args = parser.parse_args()
    try:
        if args.check_sql_result:
            output = verify_sql_result(json.loads(args.check_sql_result.read_text(encoding="utf-8")))
        elif args.check_jdbc_reports:
            output = verify_jdbc_reports(args.check_jdbc_reports)
        else:
            output = jdbc_build() if args.jdbc else build()
    except (OSError, ValueError, ET.ParseError) as exc:
        parser.exit(1, f"NOT VERIFIED: {exc}\n")
    print(json.dumps(output, indent=2, ensure_ascii=False))
