from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from app.workflow import digest
from tower.governance_release_evidence import assess, generate


class GovernanceReleaseEvidenceTests(unittest.TestCase):
    def test_lab_decisions_and_exact_request_retest(self):
        with TemporaryDirectory() as folder:
            report = generate(Path(folder) / "evidence", "a" * 40)
        clean = report["cases"]["retested"]
        blocked = report["cases"]["blocked"]
        self.assertEqual(clean["decision"]["technical_gate"], "LAB_ELIGIBLE")
        self.assertEqual(clean["decision"]["deployment_state"], "NO_GO")
        self.assertEqual(blocked["decision"]["technical_gate"], "BLOCKED")
        self.assertEqual({e["reason"] for e in blocked["decision"]["exceptions"]},
                         {"missing", "stale", "failed"})
        self.assertEqual(clean["evidence"]["change"]["record"]["observation"]["effect_count"], 1)
        for case in (clean, blocked):
            decision = dict(case["decision"])
            sha256 = decision.pop("decision_sha256")
            self.assertEqual(decision["input_set_sha256"], digest(case["evidence"]))
            self.assertEqual(sha256, digest(decision))
            self.assertFalse(decision["authorization"])
        clean["evidence"]["change"]["record"]["passed"] = False
        result = assess(clean["evidence"], report["baseline_release"])
        self.assertEqual(result["technical_gate"], "BLOCKED")
        self.assertEqual(result["exceptions"][0]["reason"], "invalid")
