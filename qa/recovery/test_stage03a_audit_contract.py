"""PM-55 transport contract checks only; no HTTP, database or worker."""

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "contracts/openapi"
BASELINE = ROOT / "docs/baseline/OA-DD-BL-V1.0/DEL-11.md"


def load(path):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError(f"duplicate key in {path.name}")
        return obj

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def references(node):
    if isinstance(node, dict):
        if "$ref" in node:
            yield node["$ref"]
        for child in node.values():
            yield from references(child)
    elif isinstance(node, list):
        for child in node:
            yield from references(child)


class AuditContractTest(unittest.TestCase):
    def setUp(self):
        self.doc = load(CONTRACTS / "stage03a-audit.json")

    def test_paths_are_frozen_pm55_subset_and_export_requires_independent_read(self):
        paths = self.doc["paths"]
        row, = (line.split("|") for line in BASELINE.read_text(encoding="utf-8").splitlines()
                if line.startswith("| PM-55 |"))
        self.assertEqual({"/api/v1/audit", "/api/v1/audit/exports"}, set(paths))
        self.assertEqual([{"HumanBearer": []}], self.doc["security"])
        for i, (method, route) in enumerate((("get", "/audit"), ("post", "/audit/exports"))):
            self.assertEqual(f"{method.upper()} {route}", row[3].split(";")[i].strip())
            self.assertEqual({method}, set(paths[f"/api/v1{route}"]))
            self.assertEqual(row[4].split(",")[i].strip(), paths[f"/api/v1{route}"][method]["x-oa-action"])
        read = paths["/api/v1/audit"]["get"]
        export = paths["/api/v1/audit/exports"]["post"]
        self.assertNotIn("requestBody", read)
        self.assertEqual(["audit.export", "audit.read"], export["x-oa-required-actions"])
        self.assertEqual({"200", "400", "401", "403", "503"}, set(read["responses"]))
        self.assertEqual({"202", "400", "401", "403", "409", "503"}, set(export["responses"]))
        self.assertEqual({"name": "Idempotency-Key", "in": "header", "required": True,
                          "schema": {"$ref": "stage03a-identity.json#/components/schemas/OpaqueId"}}, export["parameters"][1])
        for operation, status in ((read, "200"), (export, "202")):
            self.assertEqual("#/components/headers/NoStore", operation["responses"][status]["headers"]["Cache-Control"]["$ref"])

    def test_field_allowlists_exclude_raw_audit_content_and_job_delivery(self):
        schemas = self.doc["components"]["schemas"]
        self.assertEqual("CURRENT_COMPANY", schemas["Scope"]["const"])
        for item, fields in ((schemas["AuditEntry"], {"id", "action", "outcome", "occurredAt"}),
                             (schemas["AuditResponse"], {"requestId", "traceId", "data", "meta"}),
                             (schemas["AuditExportRequest"], {"scope", "criteria", "approvalRef"}),
                             (schemas["AuditExportRequest"]["properties"]["criteria"], {"from", "to"}),
                             (schemas["AuditExportResponse"], {"requestId", "traceId", "data"}),
                             (schemas["AuditExportResponse"]["properties"]["data"], {"jobId"})):
            self.assertFalse(item["additionalProperties"])
            self.assertEqual(fields, set(item["properties"]))
            self.assertEqual(fields, set(item["required"]))
        self.assertEqual(["grant.activate", "grant.revoke"], schemas["AuditEntry"]["properties"]["action"]["enum"])
        self.assertEqual("ALLOW", schemas["AuditEntry"]["properties"]["outcome"]["const"])
        self.assertEqual("no-store", self.doc["components"]["headers"]["NoStore"]["schema"]["const"])

    def test_references_resolve_only_locally(self):
        documents = {"": self.doc, "stage03a-identity.json": load(CONTRACTS / "stage03a-identity.json")}
        for ref in references(self.doc):
            with self.subTest(ref=ref):
                name, pointer = ref.split("#", 1)
                self.assertTrue(pointer.startswith("/"))
                target = documents[name]
                for part in pointer[1:].split("/"):
                    target = target[part]
                self.assertIsInstance(target, dict)
