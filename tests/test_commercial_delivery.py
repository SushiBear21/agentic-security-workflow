import json
import unittest

from tracker.commercial_delivery import HISTORY, adoption, cohort, historical


class CommercialDeliveryTests(unittest.TestCase):
    def test_fixture_value_and_hold(self):
        report = adoption(cohort())
        self.assertEqual(report["recommendation"], "hold expansion")
        self.assertEqual(report["metrics"]["activation_rate"], .75)
        self.assertEqual(report["metrics"]["retention_rate"], .75)
        self.assertEqual(report["metrics"]["completion_rate"], .8)
        self.assertEqual(report["metrics"]["api_requests"], 18)
        self.assertFalse(report["gates"]["completion_rate"])

    def test_no_success_cannot_promote(self):
        report = adoption([("p1", False, 1, 50)])
        self.assertIsNone(report["metrics"]["cost_per_success_usd"])
        self.assertEqual(report["recommendation"], "hold expansion")

    def test_prior_rehearsals_are_distinct(self):
        rows = json.loads(HISTORY.read_bytes())
        report = historical(rows)
        self.assertEqual(report["acceptance_pass_rate"], 1)
        self.assertEqual(report["candidate_block_rate"], 1)
        self.assertEqual(len(report["runs"]), 3)
        with self.assertRaises(ValueError):
            historical(rows + rows[:1])
