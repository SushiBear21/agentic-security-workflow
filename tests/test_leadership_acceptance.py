import unittest

from labs.leadership_acceptance import acquisition, cutover, evaluation, ot, practice, resume, rollout


class LeadershipAcceptanceTests(unittest.TestCase):
    def test_practice_instrumented_lookup_agreement(self):
        report = practice()
        self.assertEqual(report["modeled_annual_revenue_usd"], 82_200_000)
        self.assertEqual(report["machine_timing"]["trials_per_path"], 31)
        self.assertTrue(report["machine_timing"]["same_results"])

    def test_zero_trust_acceptance_and_denial(self):
        self.assertEqual(len(rollout()["transitions"]), 4)
        self.assertEqual(cutover("prior", approved=1, audit_healthy=True, canary_passed=True)["active"], "prior")
        self.assertEqual(cutover("prior", approved=True, audit_healthy=False, canary_passed=True)["active"], "prior")

    def test_rag_drift_fails_closed(self):
        rows = [{"case": str(i), "expected": "rejected", "actual": "rejected",
                 "expected_fixture_model_calls": 0, "fixture_model_calls": 0} for i in range(7)]
        result = {"cases": rows, "live_model_calls": 0, "benign_false_blocks": 0, "unexpected_answers": 0}
        self.assertEqual(evaluation(result)["rag_cases"], 7)
        rows[-1]["fixture_model_calls"] = 1
        with self.assertRaises(ValueError):
            evaluation(result)

    def test_acquisition_savings_can_reverse(self):
        report = acquisition()
        self.assertEqual(report["scenarios"][0]["net_savings_usd"], 2_282_000)
        self.assertEqual(report["scenarios"][-1]["recommendation"], "retain current portfolio")
        self.assertFalse(report["purchase_authorized"])

    def test_ot_hold_requires_all_three_gates(self):
        self.assertEqual(resume(True, True, None), "hold and escalate")
        self.assertEqual(ot()["tabletop_gates"].count("exercise resume"), 1)
