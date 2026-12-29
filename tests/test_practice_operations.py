import unittest

from labs.practice_director import build


class PracticeOperationsTests(unittest.TestCase):
    def setUp(self):
        packet = build()
        self.baseline = packet["baseline"]
        self.review = packet["operating_review"]

    def test_p_and_l_reconciliation_and_subcontractor_downside(self):
        partner = self.review["subcontractor_profitability"]
        self.assertEqual(partner["contribution_usd"], self.baseline["contribution_usd"])
        self.assertLess(partner["downside_contribution_usd"], partner["contribution_usd"])
        self.assertEqual(sum(row["prime_direct_usd"] + row["subcontract_cost_usd"] for row in partner["rows"]),
                         self.baseline["direct_cost_usd"])

    def test_annual_plan_and_latest_estimate(self):
        plan = self.review["annual_plan"]
        self.assertEqual(plan["planned_usd"], 82_200_000)
        self.assertEqual(len(plan["rows"]), 28)
        self.assertLess(plan["forecast_usd"], plan["planned_usd"])
        self.assertEqual(plan["forecast_usd"] - plan["planned_usd"], plan["variance_usd"])

    def test_pending_eligibility_never_counts_as_available(self):
        staffing = self.review["staffing"]
        self.assertEqual(staffing["fte"], self.baseline["fte"])
        self.assertEqual(staffing["eligible_staffing_gap"], 2)
        self.assertLessEqual(staffing["billable_hours"], staffing["available_hours"])

    def test_customer_metrics_use_explicit_denominators(self):
        rows = self.review["customer_delivery"]
        self.assertEqual(len(rows), 7)
        self.assertTrue(all(row["repeat_users"] <= row["activated"] <= row["eligible"] for row in rows))
        self.assertEqual(rows[0]["next_review"], "remove onboarding blocker")
