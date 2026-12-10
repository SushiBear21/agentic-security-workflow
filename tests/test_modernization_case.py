import unittest

from app.workflow import digest
from tower.modernization_case import assemble, brief


class ModernizationCaseTests(unittest.TestCase):
    def test_financial_reconciliation_and_scope(self):
        report = assemble()
        funding = report["funding"]
        self.assertEqual(funding["approved_planning_ceiling"], 36000)
        self.assertEqual(sum(funding["phased_funding"].values()), 36000)
        self.assertEqual(funding["budget_cut"]["reserve"], 180)
        self.assertEqual(funding["sourcing"]["net_scenario_savings"], 1600)
        self.assertIn("Fictional", brief(report))
        self.assertEqual(len(report["tabletops"]), 3)
        self.assertTrue(report["portfolio_health"]["traceable_signals"])
        self.assertTrue(all(r["actual"] is None for r in report["outcomes"]))
        self.assertEqual(report.pop("sha256"), digest(report))
