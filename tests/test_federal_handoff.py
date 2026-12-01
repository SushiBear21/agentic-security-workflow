import tempfile
import unittest
from pathlib import Path
from app import workflow
from tower.federal_handoff import denied, exercise, transition


class FederalHandoffTests(unittest.TestCase):
    def test_actual_approval_and_denial_flow(self):
        candidates = [{"candidate_id": "CVE-2021-44228|SYN-001|CMP-001",
                       "review_score": 100, "review_band": "expedited_review",
                       "assessment": {"asset_id": "SYN-001", "component_id": "CMP-001",
                                      "owner": "Fictional ops", "applicability": "needs_review"},
                       "finding": {"cve_id": "CVE-2021-44228"}}]
        snapshot = {"synthetic": True, "candidates": candidates,
                    "candidates_sha256": workflow.digest(candidates)}
        with tempfile.TemporaryDirectory() as tmp:
            row = exercise(snapshot, Path(tmp) / "case")
            self.assertTrue(row["passed"])
            self.assertEqual(row["ticket_count"], 1)
            self.assertEqual(len(row["denied"]), 5)

    def test_denial_helper_fails_open_detection(self):
        with self.assertRaises(AssertionError):
            denied(lambda: None, "denied")

    def test_denial_helper_requires_expected_reason(self):
        def wrong():
            raise ValueError("wrong")
        with self.assertRaises(AssertionError):
            denied(wrong, "expected")

    def test_transition_remains_blocked_even_if_other_gates_pass(self):
        result = transition({"passed": 10, "attempts": 10, "unexpected_tickets": 0, "p95_ms": 1},
                            {"activation_rate": 1, "retention_rate": 1, "completion_rate": 1},
                            {"status": "eligible_for_lab_release"})
        self.assertEqual(result["blocking"], ["independent_owner_acceptance"])
        self.assertFalse(result["production_authorized"])
        self.assertIsNone(result["owner_signoff"])

    def test_low_completion_and_release_blocked(self):
        result = transition({"passed": 10, "attempts": 10, "unexpected_tickets": 0, "p95_ms": 1},
                            {"activation_rate": 2/3, "retention_rate": 0.5, "completion_rate": 2/3},
                            {"status": "blocked"})
        self.assertEqual(result["blocking"], ["completion", "release", "independent_owner_acceptance"])

    def test_missing_adoption_not_a_pass(self):
        result = transition({"passed": 10, "attempts": 11, "unexpected_tickets": 1, "p95_ms": 2001},
                            {"activation_rate": None, "retention_rate": None, "completion_rate": None},
                            {"status": "blocked"})
        self.assertEqual(len(result["blocking"]), 6)


if __name__ == "__main__":
    unittest.main()
