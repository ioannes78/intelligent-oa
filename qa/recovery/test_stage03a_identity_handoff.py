"""Offline fixture/intake tests only. No IdP, OA, DB, or credentials needed."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "qa/fixtures"
SCRIPT = FIXTURES / "stage03a_identity_handoff.py"
EXAMPLE = FIXTURES / "stage03a_identity_handoff.example.json"


class IdentityHandoffTest(unittest.TestCase):
    def setUp(self):
        self.example = EXAMPLE.read_bytes()
        self.candidate = json.loads(self.example)
        # Test only: no DNS lookup; this is a reserved, made-up realm address.
        for row in self.candidate["subjects"]:
            row["issuer"] = row["issuer"].replace("fixture.invalid", "idp.example.test")
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.reference = Path(self.temp) / "approved-reference.json"
        self.reference.write_bytes(self.encoded(self.candidate))

    @staticmethod
    def encoded(value):
        return json.dumps(value).encode("utf-8")

    def run_cli(self, data, *args):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), *args], input=data,
                              capture_output=True, timeout=5)

    def check_rejected(self, data, message):
        run = self.run_cli(data, "--approved-reference", str(self.reference))
        self.assertEqual((1, b""), (run.returncode, run.stdout))
        self.assertIn(message, run.stderr)
        return run.stderr

    def test_example_only_shape_check_and_slots_match_actual_seeds(self):
        run = self.run_cli(self.example, "--check-example")
        self.assertEqual((0, b""), (run.returncode, run.stderr))
        self.assertIn(b"not an approved handoff", run.stdout)
        primary = (FIXTURES / "stage03a_identity.sql").read_text(encoding="utf-8")
        secondary = (FIXTURES / "stage03a_pm01_authority.sql").read_text(encoding="utf-8")
        for sql, row in zip((primary, secondary), json.loads(self.example)["subjects"]):
            self.assertIn(row["tenant_id"], sql)
            self.assertIn(f"'{row['account_id']}', '{row['person_id']}'", sql)
        self.assertNotIn(self.candidate["subjects"][1]["person_id"], primary)
        self.check_rejected(self.example, b"only in example mode")
        self.reference.write_bytes(self.example)
        self.check_rejected(self.example, b"only in example mode")

    def test_matching_reference_allows_row_order_but_prints_no_facts_or_authority(self):
        self.candidate["subjects"].reverse()
        run = self.run_cli(self.encoded(self.candidate), "--approved-reference", str(self.reference))
        self.assertEqual((0, b""), (run.returncode, run.stderr))
        self.assertIn(b"no authority or runtime verified", run.stdout)
        self.assertEqual([self.reference], list(Path(self.temp).iterdir()))
        for row in self.candidate["subjects"]:
            for value in row.values():
                self.assertNotIn(value.encode(), run.stdout)
        self.assertEqual(2, self.run_cli(self.encoded(self.candidate)).returncode)

    def test_exact_reference_comparison_rejects_swaps_and_issuer_spelling_changes(self):
        rows = self.candidate["subjects"]
        for key in ("sub", "issuer"):
            rows[0][key], rows[1][key] = rows[1][key], rows[0][key]
        self.check_rejected(self.encoded(self.candidate), b"differs from")
        self.candidate = json.loads(self.reference.read_bytes())
        row = self.candidate["subjects"][0]
        row["issuer"] = row["issuer"].replace("idp.", "IDP.")
        self.check_rejected(self.encoded(self.candidate), b"differs from")

    def test_rejects_duplicate_sub_slots_and_equivalent_issuer_addresses(self):
        rows = self.candidate["subjects"]
        original = rows[1].copy()
        cases = (
            ({"sub": rows[0]["sub"]}, b"distinct issuers and subjects"),
            ({"issuer": rows[0]["issuer"]}, b"distinct issuers and subjects"),
            ({"issuer": "https://IDP.example.test:443/realms/syn-one"}, b"distinct issuers and subjects"),
            ({"tenant_id": rows[0]["tenant_id"]}, b"synthetic OA fixture slot"),
            ({"person_id": rows[0]["person_id"]}, b"synthetic OA fixture slot"),
            ({"account_id": rows[1]["account_id"][:-1] + "2"}, b"synthetic OA fixture slot"),
        )
        for edits, reason in cases:
            with self.subTest(edits=edits):
                rows[1] = {**original, **edits}
                self.check_rejected(self.encoded(self.candidate), reason)
        rows.pop()
        self.check_rejected(self.encoded(self.candidate), b"exactly two")

    def test_rejects_incompatible_issuers_and_non_local_subject_format(self):
        row = self.candidate["subjects"][0]
        issuer = row["issuer"]
        for wrong in (issuer + "/", issuer + "?", issuer + "#", issuer.replace("https", "http"),
                      issuer.replace("idp.", "user@idp."), issuer.replace("/realms", ":0/realms"),
                      issuer.replace("/realms", ":65536/realms"), issuer.replace("syn-one", "syn%2Fone")):
            with self.subTest(wrong=wrong):
                row["issuer"] = wrong
                self.check_rejected(self.encoded(self.candidate), b"exact HTTPS")
        row["issuer"] = issuer
        for wrong in (row["sub"].upper(), "abc.def.ghi", "SYN-001", "synthetic-user@example.test", ""):
            with self.subTest(wrong=wrong):
                row["sub"] = wrong
                self.check_rejected(self.encoded(self.candidate), b"Keycloak UUIDv4")

    def test_rejects_extra_fields_without_echoing_names_or_values(self):
        row = self.candidate["subjects"][0]
        for key in ("password", "access_token", "private_key", "roles", "name", "synthetic_marker_key"):
            with self.subTest(key=key):
                row[key] = "intentionally-not-a-secret"
                stderr = self.check_rejected(self.encoded(self.candidate), b"unexpected subject fields")
                self.assertNotIn(key.encode(), stderr)
                self.assertNotIn(row.pop(key).encode(), stderr)

    def test_rejects_duplicate_keys_bad_json_wrong_schema_and_overlong_input(self):
        data = self.encoded(self.candidate)
        for raw, reason in ((data.replace(b'"schema": 1', b'"schema": 1, "schema": 1'), b"duplicate JSON key"),
                            (data.replace(b'"sub":', b'"sub": "unused", "sub":', 1), b"duplicate JSON key"),
                            (data + b"{}", b"invalid UTF-8 JSON"), (b"\xff", b"invalid UTF-8 JSON"),
                            (b" " * (8192 + 1), b"exceeds 8 KiB")):
            with self.subTest(reason=reason):
                self.check_rejected(raw, reason)
        # Deep arrays must fail even when the decoder can parse them.
        deep = self.run_cli(b"[" * 4000 + b"]" * 4000, "--approved-reference", str(self.reference))
        self.assertEqual((1, b""), (deep.returncode, deep.stdout))
        self.assertIn(deep.stderr.strip(), (b"DRY-RUN REJECTED: invalid UTF-8 JSON",
                                           b"DRY-RUN REJECTED: expected the version 1 facts schema"))
        self.candidate["schema"] = True
        self.check_rejected(self.encoded(self.candidate), b"version 1 facts schema")

    def test_does_not_accept_reference_by_alias_or_echo_reference_location(self):
        alias = Path(self.temp) / "reference-alias.json"
        alias.symlink_to(self.reference)
        with alias.open("rb") as candidate:
            run = subprocess.run([sys.executable, "-B", str(SCRIPT), "--approved-reference", str(self.reference)],
                                 stdin=candidate, capture_output=True, timeout=5)
        self.assertEqual(1, run.returncode)
        self.assertIn(b"separate regular file", run.stderr)
        run = self.run_cli(self.example, "--approved-reference", str(Path(self.temp) / "no-such-input.json"))
        self.assertEqual((1, b""), (run.returncode, run.stdout))
        self.assertNotIn(b"no-such-input.json", run.stderr)
