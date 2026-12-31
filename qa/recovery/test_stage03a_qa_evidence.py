"""Verify the evidence index against frozen scope; never run a product QA scenario."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
MATRIX = ROOT / "docs/stage03/03a-qa-evidence.md"
BL05 = ROOT / "docs/baseline/OA-DESIGN-BL-V1.0/BL-05.md"
DEL14 = ROOT / "docs/baseline/OA-DD-BL-V1.0/DEL-14.md"
LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
LINE_ANCHOR = re.compile(r"L(\d+)(?:-L(\d+))?")


def rows(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("| ") and line.endswith("|"):
            yield [column.strip() for column in line.strip("|").split("|")]


class Stage03aQaEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.evidence = [r for r in rows(MATRIX) if r[0].startswith("QA-")]

    def test_canonical_scope_matches_both_frozen_sources_without_duplicates(self):
        plan = [(r[0], r[4]) for r in rows(BL05) if len(r) == 6 and r[1] == "P0" and r[3] == "03-A"]
        detail = [(r[0].split()[0], r[3].partition(" · ")[0]) for r in rows(DEL14)
                  if len(r) == 5 and r[0].endswith(" P0") and r[2].endswith(" · 03-A")]
        self.assertEqual(22, len(plan))
        self.assertEqual(22, len(detail))
        self.assertEqual(set(plan), set(detail))
        self.assertCountEqual([qa for _, qa in plan], [r[0] for r in self.evidence])

    def test_each_entry_has_evidence_and_open_product_gap(self):
        for r in self.evidence:
            with self.subTest(qa=r[0]):
                self.assertEqual(5, len(r))
                qa, entry, evidence, missing, status = r
                self.assertRegex(qa, r"^QA-(?:ORG|IAM|SEC)-\d{2}$")
                self.assertTrue(entry)
                self.assertTrue(missing)
                for group in evidence.split("；"):
                    self.assertRegex(group, r"^(OFFLINE|STATIC|HISTORICAL|FIXTURE)[:：]")
                    self.assertIsNotNone(LINK.search(group))
                self.assertEqual("NOT-RUN", status, "an offline index cannot record product acceptance")

    def test_all_evidence_links_resolve_to_repository_files_and_valid_anchors(self):
        for _, href in LINK.findall(MATRIX.read_text(encoding="utf-8")):
            with self.subTest(href=href):
                relative, sep, anchor = href.partition("#")
                self.assertTrue(relative and not Path(relative).is_absolute() and ":" not in relative)
                path = (MATRIX.parent / relative).resolve()
                self.assertTrue(path.is_relative_to(ROOT) and path.is_file())
                if not sep:
                    continue
                lines = path.read_text(encoding="utf-8").splitlines()
                match = LINE_ANCHOR.fullmatch(anchor)
                if match:
                    start = int(match[1]); end = int(match[2] or start)
                    self.assertTrue(1 <= start <= end <= len(lines))
                else:
                    headings = [re.sub(r"[^\w -]", "", line.lstrip("# ").lower()).replace(" ", "-")
                                for line in lines if re.match(r"^#+ ", line)]
                    self.assertIn(anchor, headings)
