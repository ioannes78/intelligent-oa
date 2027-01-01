"""Offline tests, temporary synthetic fixture only. No remote or services."""
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[2]/"scripts/handoff/handoff.py"
spec = importlib.util.spec_from_file_location("handoff", SCRIPT)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.p = patch.object(h, "ROOT", self.root)
        self.p.start()
        self.addCleanup(self.p.stop)
        for name in h.REQUIRED:
            p = self.root/name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("{}")
        self.s = {"schema_version":1,"repository":"ioannes78/intelligent-oa",
                  "engineering_workflow": h.ENGINEERING_RULES,
                  "baseline":{"commit":"a"*40,"tree":"b"*40,"main_commit":"c"*40},
                  "design_baselines":["OA-DESIGN-BL-V1.0","OA-DD-BL-V1.0"],
                  "gates":{"G1":"BLOCKED","G2":"PENDING","C-OCI-01":"BLOCKED"},
                  "next":"review","authorization":"read only",
                  "stage02c":"CLOSED-CONDITIONAL","stage03":"NOT-STARTED","task":"XAI-01"}
        self.save()
    def save(self):
        (self.root/"docs/project/state.json").write_text(json.dumps(self.s))
    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.root),*args],text=True,
                                       stderr=subprocess.DEVNULL).strip()
    def test_check_valid_but_gates_blocked(self):
        self.assertEqual(h.check()["check"],"PASS")
        self.assertEqual(h.check()["gates"]["G1"],"BLOCKED")
    def test_missing(self):
        (self.root/"AGENTS.md").unlink()
        self.assertIn("AGENTS.md",h.check()["failures"])
    def test_invalid_state(self):
        self.s["baseline"]["commit"]="wrong"; self.save()
        self.assertIn("baseline.commit",h.check()["failures"])
    def test_no_network_environment(self):
        with patch.object(h.subprocess,"run",side_effect=AssertionError("no process")):
            self.assertIn("presence only",h.environment()["scope"])
            self.assertEqual(h.environment()["engineering_workflow"], h.ENGINEERING_RULES)
    def test_engineering_workflow_requires_tracked_entry_and_canonical_path(self):
        self.assertEqual(h.check()["engineering_workflow"], h.ENGINEERING_RULES)
        self.s["engineering_workflow"] = "other.md"
        self.save()
        (self.root/h.ENGINEERING_RULES).unlink()
        self.assertEqual(h.check()["failures"], [h.ENGINEERING_RULES, "engineering_workflow"])
    def test_missing_git_blocks(self):
        with self.assertRaises(ValueError): h.snapshot()
    def test_real_local_git_and_dirty_detection(self):
        self.git("init","-b","fixture")
        self.git("add",".")
        self.git("-c","user.name=fixture","-c","user.email=fixture@example.invalid","commit","-m","fixture base")
        self.s["baseline"]["commit"]=self.git("rev-parse","HEAD")
        self.s["baseline"]["tree"]=self.git("rev-parse","HEAD^{tree}")
        self.save()
        self.git("add",".")
        self.git("-c","user.name=fixture","-c","user.email=fixture@example.invalid","commit","-m","fixture state")
        self.assertFalse(h.snapshot()["dirty"])
        self.assertEqual(h.snapshot()["engineering_workflow"], h.ENGINEERING_RULES)
        (self.root/"AGENTS.md").write_text("changed")
        self.assertTrue(h.snapshot()["dirty"])
        self.s["baseline"]["tree"]="d"*40;self.save()
        with self.assertRaises(ValueError):h.snapshot()

if __name__ == "__main__":
    unittest.main()
