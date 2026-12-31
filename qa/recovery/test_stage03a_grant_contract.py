"""Static contract checks only: never load HTTP, authorization providers or a database."""

import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
OPENAPI = ROOT / "contracts/openapi"
CONTRACT = OPENAPI / "stage03a-grant-writes.json"
IDENTITY = OPENAPI / "stage03a-identity.json"
BASELINE = ROOT / "docs/baseline/OA-DD-BL-V1.0/DEL-11.md"


def without_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate contract key: {key}")
        obj[key] = value
    return obj


def load(file):
    return json.loads(file.read_text(encoding="utf-8"), object_pairs_hook=without_duplicate_keys)


def references(node):
    if isinstance(node, dict):
        if "$ref" in node:
            yield node["$ref"]
        for child in node.values():
            yield from references(child)
    elif isinstance(node, list):
        for child in node:
            yield from references(child)


class GrantWriteContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = {CONTRACT.name: load(CONTRACT), IDENTITY.name: load(IDENTITY)}
        cls.contract = cls.docs[CONTRACT.name]
        cls.paths = cls.contract["paths"]
        cls.schemas = cls.contract["components"]["schemas"]
        cls.by_action = {item["post"]["x-oa-action"]: item["post"] for item in cls.paths.values()}

    def resolve(self, ref, source=CONTRACT.name):
        file, sep, pointer = ref.partition("#")
        self.assertEqual(sep, "#")
        self.assertRegex(pointer, r"^/components/(schemas|headers|parameters|responses)/\w+$")
        node = self.docs[file or source]
        for key in pointer[1:].split("/"):
            node = node[key]
        self.assertIsInstance(node, dict)
        return node

    def request_schema(self, action):
        content = self.by_action[action]["requestBody"]
        self.assertIs(content["required"], True)
        self.assertEqual(set(content["content"]), {"application/json"})
        return self.resolve(content["content"]["application/json"]["schema"]["$ref"])

    def test_frozen_routes_only_and_human_security(self):
        frozen = {}
        for line in BASELINE.read_text(encoding="utf-8").splitlines():
            if not line.startswith(("| PM-06 |", "| PM-07 |", "| PM-08 |")):
                continue
            _, _, _, paths, actions, *_ = line.split("|")
            for route, action in zip(paths.strip().split("; "), actions.strip().split(", "), strict=True):
                method, path = route.split()
                self.assertEqual(method, "POST")
                frozen[f"/api/v1{path}"] = action
        self.assertEqual(len(frozen), 6)
        self.assertEqual(set(self.paths), set(frozen))
        self.assertEqual(self.contract["openapi"], "3.1.0")
        self.assertEqual(self.contract["x-oa-status"], "unregistered-draft")
        self.assertNotIn("servers", self.contract)
        self.assertNotIn("webhooks", self.contract)
        self.assertEqual(self.contract["security"], [{"HumanBearer": []}])
        self.assertEqual(self.contract["components"]["securitySchemes"], {
            "HumanBearer": {"type": "http", "scheme": "bearer"}
        })
        operation_ids = set()
        for path, action in frozen.items():
            with self.subTest(path=path):
                self.assertEqual(set(self.paths[path]), {"post"})
                op = self.paths[path]["post"]
                self.assertEqual(op["x-oa-action"], action)
                self.assertNotIn("security", op)  # No weaker operation-level override.
                self.assertNotIn("callbacks", op)
                self.assertNotIn("servers", op)
                self.assertNotIn(op["operationId"], operation_ids)
                operation_ids.add(op["operationId"])

    def test_all_references_resolve_offline(self):
        for file, doc in self.docs.items():
            for ref in references(doc):
                with self.subTest(file=file, ref=ref):
                    self.resolve(ref, source=file)

    def test_idempotency_and_version_parameters(self):
        versioned = {"grant.approve", "grant.reject", "grant.revoke"}
        for path, item in self.paths.items():
            with self.subTest(path=path):
                op = item["post"]
                action = op["x-oa-action"]
                parameters = []
                for ref in op["parameters"]:
                    parameter = self.resolve(ref["$ref"])
                    if "$ref" in parameter:
                        parameter = self.resolve(parameter["$ref"])
                    parameters.append(parameter)
                self.assertNotIn("query", {p["in"] for p in parameters})
                path_parameters = {p["name"] for p in parameters if p["in"] == "path" and p["required"]}
                self.assertEqual(path_parameters, set(re.findall(r"{(\w+)}", path)))
                self.assertEqual(len(path_parameters), 0 if action.endswith(".draft") else 1)
                headers = {p["name"]: p for p in parameters if p["in"] == "header"}
                self.assertEqual(set(headers), {"X-Request-Id", "Idempotency-Key"} |
                                 ({"If-Match"} if action in versioned else set()))
                self.assertIs(headers["Idempotency-Key"]["required"], True)
                self.assertEqual("expectedRowVersion" in self.request_schema(action)["properties"],
                                 action in versioned)
                if action in versioned:
                    self.assertNotIn("expectedRowVersion", self.request_schema(action).get("required", []))
        pattern = self.contract["components"]["parameters"]["IfMatch"]["schema"]["pattern"]
        self.assertRegex('"0"', pattern)
        for invalid in ('"00"', '"-1"', '0', '*', 'W/"0"', '"0", "1"', '"0"\n'):
            self.assertNotRegex(invalid, pattern)

    def test_body_allowlists_and_reason_boundaries(self):
        expected = {
            "role.draft": ({"code", "actions", "scope", "conditions"}, {"code", "actions", "scope", "conditions"}),
            "policy.draft": ({"code", "actions", "scope", "conditions"}, {"code", "actions", "scope", "conditions"}),
            "grant.approve": ({"reason", "expectedRowVersion"}, set()),
            "grant.reject": ({"reason", "expectedRowVersion"}, {"reason"}),
            "grant.activate": ({"approvalRef", "reason"}, {"approvalRef", "reason"}),
            "grant.revoke": ({"approvalRef", "reason", "expectedRowVersion"}, {"approvalRef", "reason"}),
        }
        for action, (fields, required) in expected.items():
            with self.subTest(action=action):
                schema = self.request_schema(action)
                self.assertIs(schema["additionalProperties"], False)
                self.assertEqual(set(schema["properties"]), fields)
                self.assertEqual(set(schema.get("required", [])), required)
                if "reason" in fields:
                    self.assertEqual(self.resolve(schema["properties"]["reason"]["$ref"])["type"], "string")
        conditions = self.schemas["DraftConditions"]
        self.assertIs(conditions["additionalProperties"], False)
        self.assertEqual(set(conditions["properties"]), {"purpose", "validFrom", "validTo"})
        draft = self.schemas["DraftRequest"]["properties"]
        self.assertEqual(draft["scope"]["const"], "COMPANY")
        self.assertIs(draft["actions"]["uniqueItems"], True)
        self.assertEqual(set(draft["actions"]["items"]["enum"]), {
            "org.create", "org.update", "org.deactivate", "person.create", "account.update",
            "appointment.create", "appointment.end"
        })
        self.assertNotIn("ReasonRef", self.schemas)

    def test_success_projections_and_safe_errors(self):
        expected = {
            "role.draft": ("201", {"draftId"}),
            "policy.draft": ("201", {"draftId"}),
            "grant.approve": ("200", {"decisionRef"}),
            "grant.reject": ("200", {"decisionRef"}),
            "grant.activate": ("200", {"grantId", "grantState", "rowVersion"}),
            "grant.revoke": ("200", {"grantId", "grantState", "rowVersion"}),
        }
        for action, (code, fields) in expected.items():
            with self.subTest(action=action):
                responses = self.by_action[action]["responses"]
                errors = {"400", "401", "403", "409", "503"}
                self.assertEqual(set(responses), {code} | errors)
                for status, ref in responses.items():
                    response = self.resolve(ref["$ref"])
                    self.assertEqual(self.resolve(response["headers"]["Cache-Control"]["$ref"])["schema"]["const"], "no-store")
                    schema_ref = response["content"]["application/json"]["schema"]["$ref"]
                    if status in errors:
                        self.assertEqual(schema_ref, "stage03a-identity.json#/components/schemas/ErrorResponse")
                        continue
                    schema = self.resolve(schema_ref)
                    if action in {"grant.activate", "grant.revoke"}:
                        effect = schema["properties"]["data"]["properties"]
                        version, state = (0, "ACTIVE") if action == "grant.activate" else (1, "REVOKED")
                        self.assertEqual(effect, {"rowVersion": {"const": version}, "grantState": {"const": state}})
                        schema = self.resolve(schema["$ref"])
                    data = schema["properties"]["data"]
                    self.assertIs(data["additionalProperties"], False)
                    self.assertEqual(set(data["required"]), fields)
                    self.assertEqual(set(data["properties"]), fields)
                    self.assertEqual(schema["$ref"], "#/components/schemas/SuccessEnvelope")
        envelope = self.schemas["SuccessEnvelope"]
        self.assertIs(envelope["additionalProperties"], False)
        self.assertEqual(set(envelope["required"]), {"requestId", "traceId", "data"})
        self.assertEqual(set(envelope["properties"]), {"requestId", "traceId", "data"})


if __name__ == "__main__":
    unittest.main()
