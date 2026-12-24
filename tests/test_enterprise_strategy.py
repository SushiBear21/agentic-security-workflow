import unittest

from labs.enterprise_governance_extensions import architecture_board, board, data_transformation, knowledge_graph, regulatory
from labs.enterprise_risk_governance import review
from labs.enterprise_strategy import acquisitions, capture, customers, finance, product_strategy, transformation


class StrategyTests(unittest.TestCase):
    def test_budget_and_cost_sensitivity(self):
        investment = finance()
        self.assertEqual(transformation(investment)["total_budget_usd"], 50_000_000)
        self.assertLessEqual(investment["selected_upfront_usd"], investment["capital_ceiling_usd"])
        self.assertTrue(all(row["doubled_inference_npv_usd"] < row["npv_usd"]
                            for row in investment["options"]))
        self.assertEqual(finance(ceiling=1)["selected"], [])

    def test_three_maturity_profiles_and_staged_controls(self):
        rows = acquisitions()["targets"]
        self.assertEqual(len({row["maturity"] for row in rows}), 3)
        for row in rows:
            self.assertEqual([stage["day"] for stage in row["plan"]], [30, 60, 100])
            self.assertLess(row["target_residual_loss"]["expected_usd"], row["inherited_loss"]["expected_usd"])
        self.assertTrue(rows[-1]["decision"].startswith("hold"))

    def test_rule_specific_deadlines_and_appetite_reporting(self):
        self.assertEqual(regulatory()["board_reporting"]["open_timing_findings"], 1)
        self.assertEqual(regulatory((72, 72, 720))["board_reporting"]["open_timing_findings"], 0)
        packet = board(review(), transformation(finance()), acquisitions(), regulatory())
        self.assertEqual(packet["open_remediations"], 4)
        self.assertEqual(packet["approvals"]["risk_acceptance"], "pending")

    def test_scope_and_remediation(self):
        self.assertEqual(architecture_board()["exception_review"]["at_expiry"], "hold")
        self.assertTrue(knowledge_graph()["draft_supported_by_policy"])
        post = data_transformation()
        self.assertEqual(len(post["exposure_before"]), 1)
        self.assertEqual(post["exposure_after"], [])
        self.assertEqual(post["discovery"]["ai_export"], "deny")

    def test_customer_decisions_and_submission_holds(self):
        report = customers()
        self.assertEqual(len(report["accounts"]), 3)
        self.assertEqual(next(r for r in report["accounts"] if r["blocker"])["executive_review"]["decision"],
                         "clear deployment dependency")
        self.assertEqual(len(product_strategy()["release_gates"]), 4)
        bids = capture()
        self.assertFalse(bids["submission_authorized"])
        self.assertEqual([r["decision"] for r in bids["bid_models"]], ["bid for internal review", "no bid"])
