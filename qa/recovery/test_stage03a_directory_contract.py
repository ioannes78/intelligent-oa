"""Static PM-04/05 read contract checks; no application or database connection."""

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
OPENAPI = ROOT / "contracts/openapi"
CONTRACT = OPENAPI / "stage03a-organization-reads.json"
BASELINE = ROOT / "docs/baseline/OA-DD-BL-V1.0/DEL-11.md"


def load(path):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError(f"Duplicate key in {path.name}")
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def refs(node):
    if isinstance(node, dict):
        if "$ref" in node:
            yield node["$ref"]
        for child in node.values():
            yield from refs(child)
    if isinstance(node, list):
        for child in node:
            yield from refs(child)


class DirectoryContractTest(unittest.TestCase):
    def setUp(self):
        self.doc = load(CONTRACT)

    def test_only_two_get_operations_with_frozen_action_mapping(self):
        baseline = BASELINE.read_text(encoding="utf-8")
        paths = self.doc["paths"]
        self.assertEqual({"/api/v1/orgs", "/api/v1/people"}, set(paths))
        self.assertEqual([{"HumanBearer": []}], self.doc["security"])
        for pm, route, action in (("PM-04", "orgs", "org.read"), ("PM-05", "people", "person.read")):
            row, = (line.split("|") for line in baseline.splitlines() if line.startswith(f"| {pm} |"))
            self.assertEqual(f"GET /{route}", row[3].split(";", 1)[0].strip())
            self.assertEqual(action, row[4].split(",", 1)[0].strip())
            self.assertEqual({"get"}, set(paths[f"/api/v1/{route}"]))
            get = paths[f"/api/v1/{route}"]["get"]
            self.assertEqual(action, get["x-oa-action"])
            self.assertNotIn("requestBody", get)
            self.assertEqual({"RequestId", "PageSize", "Cursor"},
                             {p["$ref"].rsplit("/", 1)[-1] for p in get["parameters"]})
            self.assertEqual({"200", "400", "401", "403", "503"}, set(get["responses"]))
            self.assertEqual("#/components/headers/NoStore", get["responses"]["200"]["headers"]["Cache-Control"]["$ref"])

    def test_projection_cannot_add_fields_or_replace_hidden_name_with_null(self):
        components = self.doc["components"]
        schemas = components["schemas"]
        self.assertEqual("no-store", components["headers"]["NoStore"]["schema"]["const"])
        self.assertEqual("#/components/headers/NoStore", components["responses"]["Error"]["headers"]["Cache-Control"]["$ref"])
        for kind, required in (("Org", {"kind", "id", "name"}), ("Person", {"kind", "id"})):
            entry = schemas[f"{kind}Entry"]
            self.assertFalse(entry["additionalProperties"])
            self.assertEqual(required, set(entry["required"]))
            self.assertEqual({"kind", "id", "name"}, set(entry["properties"]))
            self.assertEqual("string", entry["properties"]["name"]["type"])
        self.assertEqual(["cursor"], schemas["Meta"]["required"])
        for prefix in ("Org", "People"):
            response = schemas[f"{prefix}Response"]
            self.assertFalse(response["additionalProperties"])
            self.assertEqual({"requestId", "traceId", "data", "meta"}, set(response["required"]))
            self.assertEqual(100, response["properties"]["data"]["maxItems"])

    def test_refs_resolve_only_inside_the_reviewed_contract_pair(self):
        for ref in refs(self.doc):
            with self.subTest(ref=ref):
                name, pointer = ref.split("#", 1)
                self.assertIn(name, {"", "stage03a-identity.json"})
                node = self.doc if not name else load(OPENAPI / name)
                self.assertTrue(pointer.startswith("/"))
                for part in pointer[1:].split("/"):
                    node = node[part]
                self.assertIsInstance(node, dict)
