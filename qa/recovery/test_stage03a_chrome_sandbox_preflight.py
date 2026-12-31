"""CLI tests using synthetic JSON only; no sandbox probes or host access."""

import json
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT = (Path(__file__).resolve().parents[2]
          / "scripts/dev/stage03a-chrome-sandbox-preflight.py")
RECORD_REF = "CFT-PRIVATE-RECORD-0123456789abcdef0123456789abcdef"
PRIVATE_TEXT = "synthetic-credential-at-private.example"


def cli(*args, raw=b""):
    return subprocess.run([sys.executable, "-B", str(SCRIPT), *args], input=raw,
                          capture_output=True, timeout=5)


def submit(observations):
    return cli("--observations", raw=json.dumps(observations).encode("utf-8"))


class ChromeSandboxPreflightTest(unittest.TestCase):
    def setUp(self):
        result = cli("--template")
        self.assertEqual(0, result.returncode)
        self.assertEqual(b"", result.stderr)
        self.blank = json.loads(result.stdout)
        self.complete = {
            **self.blank,
            "private_record_ref": RECORD_REF,
            "same_target_context": True,
            "host_security_policy_unchanged": True,
            "user_namespace_limit": "POSITIVE",
            "unprivileged_user_namespace_probe": "ALLOWED",
            "no_new_privs": "SET",
            "normal_chrome_sandbox": "VERIFIED",
        }

    def report(self, result, status, exit_code):
        self.assertEqual(exit_code, result.returncode, result.stderr)
        self.assertEqual(b"", result.stderr)
        self.assertNotIn(RECORD_REF.encode("ascii"), result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(status, report["status"])
        for key in ("browser_run_by_helper", "authorizes_execution", "establishes_browser_readiness"):
            self.assertIs(report[key], False)
        return report

    def test_no_input_or_blank_template_is_not_run(self):
        # The default ignores stdin; it has no implicit host or file scan.
        result = self.report(cli(raw=b"not JSON"), "NOT-RUN", 3)
        self.assertEqual("none", result["source"])
        result = self.report(submit(self.blank), "NOT-RUN", 3)
        self.assertEqual("submitted-observations", result["source"])
        self.assertEqual("NOT-RUN", result["normal_chrome_sandbox"])

    def test_historical_baseline_is_blocked_not_a_live_diagnosis(self):
        result = self.report(cli("--baseline"), "BLOCKED", 4)
        self.assertEqual("recorded-intake-baseline", result["source"])
        self.assertEqual(["user-namespace-limit-zero", "unprivileged-user-namespace-denied"],
                         result["blockers"])
        self.assertEqual("SET", result["no_new_privs"])
        self.assertEqual("NOT-RUN", result["normal_chrome_sandbox"])

    def test_every_missing_observation_prevents_review(self):
        for key, empty in self.blank.items():
            if key == "schema_version":
                continue
            with self.subTest(key=key):
                result = self.report(submit({**self.complete, key: empty}), "INCOMPLETE", 5)
                self.assertEqual([key], result["missing"])
                self.assertEqual([], result["blockers"])

    def test_negative_or_conflicting_evidence_cannot_be_overridden(self):
        for key, negative, reason in (
            ("user_namespace_limit", "ZERO", "user-namespace-limit-zero"),
            ("unprivileged_user_namespace_probe", "DENIED", "unprivileged-user-namespace-denied"),
            ("normal_chrome_sandbox", "BLOCKED", "normal-chrome-sandbox-blocked"),
            ("same_target_context", False, "observations-not-from-same-target-context"),
            ("host_security_policy_unchanged", False, "host-security-policy-not-preserved"),
        ):
            for observations in (self.blank, self.complete):
                with self.subTest(key=key, reference=observations["private_record_ref"] is not None):
                    result = self.report(submit({**observations, key: negative}), "BLOCKED", 4)
                    self.assertEqual([reason], result["blockers"])

    def test_complete_consistent_observations_only_mark_readiness_for_human_review(self):
        for no_new_privs in ("SET", "NOT-SET"):
            with self.subTest(no_new_privs=no_new_privs):
                result = self.report(submit({**self.complete, "no_new_privs": no_new_privs}),
                                     "READY-FOR-HUMAN-REVIEW", 0)
                self.assertEqual([], result["missing"])
                self.assertEqual([], result["blockers"])

    def assert_rejected(self, result, code=1):
        self.assertEqual(code, result.returncode)
        self.assertEqual(b"", result.stdout)
        self.assertIn(b"Invalid", result.stderr)
        for private_text in (PRIVATE_TEXT, RECORD_REF):
            self.assertNotIn(private_text.encode("ascii"), result.stderr)

    def test_exact_schema_and_types_are_required_without_echoing_input(self):
        missing = self.complete.copy()
        del missing["no_new_privs"]
        invalid = (
            missing,
            {**self.complete, PRIVATE_TEXT: PRIVATE_TEXT},
            {**self.complete, "authorizes_execution": True},
            {**self.complete, "schema_version": True},
            {**self.complete, "schema_version": 1.0},
            {**self.complete, "schema_version": 2},
            {**self.complete, "same_target_context": 1},
            {**self.complete, "host_security_policy_unchanged": "true"},
            {**self.complete, "user_namespace_limit": 1},
            {**self.complete, "unprivileged_user_namespace_probe": None},
            {**self.complete, "no_new_privs": [PRIVATE_TEXT]},
            {**self.complete, "normal_chrome_sandbox": {"result": "VERIFIED"}},
            {**self.complete, "private_record_ref": PRIVATE_TEXT},
            {**self.complete, "private_record_ref": RECORD_REF + "\n"},
            [self.complete],
        )
        for i, observations in enumerate(invalid):
            with self.subTest(case=i):
                self.assert_rejected(submit(observations))

    def test_malformed_duplicate_nonstandard_or_excessive_input_is_rejected(self):
        valid = json.dumps(self.complete).encode("utf-8")
        for raw in (
            b"",
            b"\xff",
            b"\xef\xbb\xbf" + valid,
            b'{"schema_version":true,"schema_version":1,' + valid[1:],
            valid.replace(b'"SET"', b'NaN'),
            valid.replace(b'"SET"', b'Infinity'),
            valid + b" {}",
            b"[" * 2000 + b"]" * 2000,
            valid.ljust(4097),
        ):
            with self.subTest(size=len(raw)):
                self.assert_rejected(cli("--observations", raw=raw))
        self.report(cli("--observations", raw=valid.ljust(4096)), "READY-FOR-HUMAN-REVIEW", 0)

    def test_bad_cli_usage_never_echoes_arguments(self):
        for args in ((PRIVATE_TEXT,), ("--" + PRIVATE_TEXT,), ("--base",), ("--template", "--observations")):
            with self.subTest(argument_count=len(args)):
                self.assert_rejected(cli(*args), code=2)


if __name__ == "__main__":
    unittest.main()
