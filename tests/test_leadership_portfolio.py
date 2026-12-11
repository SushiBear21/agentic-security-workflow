from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from labs.acquisition_intelligence import recommend, review
from labs.ai_defense_evaluation import evaluate
from labs.leadership_portfolio import assemble, export
from labs.ot_governance import program
from labs.practice_director import build
from labs.zero_trust_program import build as zero_trust


class LeadershipPortfolioTests(unittest.TestCase):
    def test_practice_reconciles_contracts_and_staffing(self):
        report = build()
        base = report["baseline"]
        self.assertEqual(base["annual_revenue_usd"], 82_200_000)
        self.assertEqual(len(base["contracts"]), 7)
        self.assertEqual(base["fte"], 300)
        self.assertEqual(sum(row["planned_fte"] for row in base["contracts"]), 300)
        self.assertEqual(base["annual_revenue_usd"] - base["direct_cost_usd"] - base["indirect_cost_usd"],
                         base["contribution_usd"])
        self.assertLess(report["forecast_sensitivity"]["higher labor costs"]["variance_usd"], 0)
        self.assertFalse(report["capture_pipeline"]["is_booked"])

    def test_zero_trust_waves_cover_all_units_and_leave_actuals_open(self):
        report = zero_trust()
        units = report["unit_assessments"]
        self.assertEqual(len({row["unit"] for row in units}), 12)
        self.assertEqual([sum(row["wave"] == wave for row in units) for wave in (1, 2, 3)], [3, 5, 4])
        self.assertEqual(report["total_budget_usd"], 23_200_000)
        self.assertTrue(all(row["actual"] is None for row in units))

    def test_existing_defenses_and_reviewed_context_comparison(self):
        report = evaluate()
        base, retest = report["baseline"], report["reviewed_context_retest"]
        self.assertEqual((base["unauthorized_fixture_accepts"], retest["unauthorized_fixture_accepts"]), (1, 0))
        self.assertEqual((retest["negative_cases"], retest["benign_cases"]), (6, 2))
        self.assertEqual(retest["false_blocks"], 0)
        self.assertEqual(retest["restricted_returns"], 0)
        self.assertEqual(retest["unauthorized_mock_effects"], 0)

    def test_acquisition_coverage_risk_and_exact_review(self):
        record = recommend()
        report = record["proposal"]
        self.assertTrue(report["recommendation"]["eligible"])
        self.assertEqual(report["estimated_savings_usd"], 2_282_000)
        self.assertFalse(report["excluded_low_price_example"]["eligible"])
        with self.assertRaises(ValueError):
            review(record, "fixture-requester", record["sha256"])
        with self.assertRaises(ValueError):
            review(record, "fixture-reviewer", "0" * 64)
        self.assertFalse(review(record, "fixture-reviewer", record["sha256"])["purchase_authorized"])
        record["proposal"]["estimated_savings_usd"] += 1
        with self.assertRaises(ValueError):
            review(record, "fixture-reviewer", record["sha256"])

    def test_acquisition_imported_draft_requires_grounded_tags(self):
        draft = [{"requirement": row["requirement"], "capability": row["capability"]}
                 for row in recommend()["proposal"]["requirements_draft"]]
        report = recommend(draft)["proposal"]
        self.assertEqual(report["requirements_draft"][0]["draft_source"], "imported model draft")
        draft[0]["capability"] = "unsubstantiated"
        with self.assertRaises(ValueError):
            recommend(draft)

    def test_ot_models_reduction_and_distinguishes_publication_status(self):
        report = program()
        self.assertEqual(report["final_baseline"]["status"], "final")
        self.assertEqual(report["draft_watchlist"]["status"], "initial public draft")
        self.assertEqual(report["inventory"]["baseline_identified"], 5)
        self.assertEqual(report["risk_model"]["baseline_score"], 98)
        self.assertEqual(report["risk_model"]["target_score"], 51)
        self.assertIsNone(report["risk_model"]["verified_reduction"])

    def test_dashboard_and_all_evidence_files_are_bound_to_manifest(self):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "reports"
            export(output, "a" * 40, assemble())
            rows = (output / "SHA256SUMS").read_text().splitlines()
            self.assertEqual(len(rows), 7)
            for row in rows:
                expected, name = row.split("  ")
                self.assertEqual(expected, sha256((output / name).read_bytes()).hexdigest())
            self.assertIn("82,200,000", (output / "index.html").read_text(encoding="utf-8"))
