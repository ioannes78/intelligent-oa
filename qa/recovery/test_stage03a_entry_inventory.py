"""Cross-check the 03-A transport inventory, not runtime availability or product QA."""

from collections import Counter
import json
import re
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
DEL11 = ROOT / "docs/baseline/OA-DD-BL-V1.0/DEL-11.md"
CONTRACTS = ROOT / "contracts/openapi"
DOCUMENTS = (
    "stage03a-identity.json", "stage03a-organization-reads.json", "stage03a-organization-writes.json",
    "stage03a-grant-writes.json", "stage03a-audit.json",
)
PM = {"PM-01", "PM-04", "PM-05", "PM-06", "PM-07", "PM-08", "PM-55"}
PM55_ACTIONS = {"audit.read", "audit.export"}
METHODS = {"get", "post", "patch", "put", "delete", "head", "options", "trace"}


def frozen_all():
    seen = set()
    for line in DEL11.read_text(encoding="utf-8").splitlines():
        if not line.startswith("| PM-"):
            continue
        fields = [value.strip() for value in line.strip("|").split("|")]
        pm = fields[0]
        if pm not in PM:
            continue
        if pm in seen:
            raise ValueError(f"Duplicate frozen entry {pm}")
        seen.add(pm)
        for endpoint, action in zip(fields[2].split(";"), fields[3].split(","), strict=True):
            action = action.strip()
            if pm == "PM-55" and action not in PM55_ACTIONS:
                continue
            method, route = endpoint.strip().split()
            yield pm, method.lower(), f"/api/v1{route}", action
    if seen != PM:
        raise ValueError("Missing frozen PM rows")


def candidates():
    for name in DOCUMENTS:
        doc = json.loads((CONTRACTS / name).read_text(encoding="utf-8"))
        for path, item in doc["paths"].items():
            for method, endpoint in item.items():
                if method not in METHODS:
                    continue
                yield (method, path, endpoint["x-oa-action"]), endpoint, doc


def parameter_names(operation, doc):
    for raw in operation.get("parameters", []):
        value = raw
        if "$ref" in raw and raw["$ref"].startswith("#/components/parameters/"):
            value = doc["components"]["parameters"][raw["$ref"].split("/")[-1]]
        if "name" in value:
            yield value["in"], value["name"].lower(), value.get("required", False)


class EntryInventoryTest(unittest.TestCase):
    def test_exact_frozen_slice_without_duplicate_routes_actions_or_extensions(self):
        baseline = list(frozen_all())
        self.assertEqual({"PM-01": 2, "PM-04": 4, "PM-05": 5, "PM-06": 2, "PM-07": 2, "PM-08": 2, "PM-55": 2},
                         Counter(pm for pm, *_ in baseline))
        actual = [key for key, *_ in candidates()]
        self.assertCountEqual([tuple(key) for _, *key in baseline], actual)
        self.assertEqual(19, len({(method, path) for method, path, _ in actual}))
        self.assertEqual(19, len({action for _, _, action in actual}))

    def test_reads_are_bodyless_and_each_write_requires_an_idempotency_header(self):
        counts = Counter()
        for (method, path, _), operation, doc in candidates():
            with self.subTest(method=method, path=path):
                counts[method == "get"] += 1
                headers = list(parameter_names(operation, doc))
                if method == "get":
                    self.assertNotIn("requestBody", operation)
                    self.assertFalse(any(name == "idempotency-key" for _, name, _ in headers))
                else:
                    self.assertIn(("header", "idempotency-key", True), headers)
                    self.assertTrue(operation["requestBody"]["required"])
        self.assertEqual({True: 4, False: 15}, counts)

    def test_offline_inventory_has_not_enabled_runtime_or_closed_product_qa(self):
        state = json.loads((ROOT / "docs/project/state.json").read_text(encoding="utf-8"))
        scoped = state["stage03a_local"]
        self.assertEqual(22, scoped["scope_p0_count"])
        for name in ("audit_http_registered", "directory_http_registered", "grant_write_http_registered",
                     "organization_write_http_registered", "grant_policy_draft_subtype_wired", "grant_review_authority_wired"):
            self.assertIs(scoped[name], False)
        self.assertEqual("NOT-RUN", scoped["service_integration"])
        self.assertEqual("NOT-RUN", scoped["pm01_web_browser_integration"])
        self.assertEqual("NOT-RUN", scoped["pm01_pooled_db_integration"])
        self.assertEqual("BLOCKED", state["gates"]["C-OCI-01"])
        self.assertIn("PRODUCT-ACCEPTANCE-NOT-RUN", state["gates"]["G3"])

    def test_sql_inventory_is_complete_and_preserves_versioned_checkpoints(self):
        doc = ROOT / "docs/stage03/03a-closeout-runbook.md"
        body = doc.read_text(encoding="utf-8")
        table = body.split("### PostgreSQL 夹具逐版清单（已执行）", 1)[1].split("### 第一批运行许可：只测 PostgreSQL", 1)[0]
        rows = re.findall(r"(?m)^\| (V\d{3}) \| (.+)$", table)
        self.assertEqual([f"V{i:03d}" for i in range(3, 17)], [version for version, _ in rows])
        actual = re.findall(r"\]\(\.\./\.\./db/verification/(stage03a_[\w]+\.sql)\)", table)
        expected = [p.name for p in (ROOT / "db/verification").glob("stage03a_*.sql")]
        self.assertCountEqual(expected, actual)
        by_version = dict(rows)
        self.assertIn("stage03a_audit_export_queue.sql", by_version["V013"])
        self.assertIn("才迁 V014", by_version["V013"])
        self.assertIn("stage03a_audit_export_queued_audit.sql", by_version["V014"])
        for version in ("V012", "V013", "V014", "V016"):
            self.assertIn("owner → `oa_runtime` 两次直连", by_version[version])
