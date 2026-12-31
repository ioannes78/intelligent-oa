#!/usr/bin/env python3
"""Emit a content-addressed plan. Never run SQL, spawn a process or open a connection."""

import hashlib
import json
from pathlib import Path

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


if __name__ == "__main__":
    print(json.dumps(build(), indent=2, ensure_ascii=False))
