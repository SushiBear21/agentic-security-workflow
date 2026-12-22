from datetime import date
import unittest

from app.workflow import digest
from labs.enterprise_governance import risk_model
from labs.enterprise_risk_governance import ROLES, authorize, challenge, dashboard, disposition, review, validate_treatment


class RiskReviewTests(unittest.TestCase):
    def test_legacy_calculation_remains_reproducible(self):
        self.assertEqual(risk_model()["baseline"]["expected_usd"], 378042)
        self.assertEqual(risk_model()["with_control"]["expected_usd"], 175367)

    def test_challenger_and_assurer_cannot_own_or_accept(self):
        with self.assertRaises(ValueError):
            authorize(ROLES, {"owner": "engineering-owner", "challenger": "security-risk",
                              "assurer": "internal-audit", "acceptor": "internal-audit"})

    def test_separate_assessment_bound_to_current_design_and_check(self):
        design = {"id": "risk", "controls": ["approval"]}
        decision = challenge(design, "approval", "security-risk")
        receipt = {"design_sha256": digest(design), "witnessed_check": "approval", "observed": True}
        self.assertEqual(validate_treatment(design, decision, receipt, "internal-audit")["outcome"], "pass")
        changed = dict(design, controls=["approval", "other"])
        self.assertEqual(validate_treatment(changed, decision, receipt, "internal-audit")["outcome"], "insufficient")

    def test_expired_exception_and_unverified_treatment(self):
        packet = review()
        rows = {r["risk_id"]: r for r in packet["risks"]}
        self.assertEqual(rows["RESILIENCE"]["state"], "expired exception; escalate")
        self.assertIsNone(rows["SUPPLY"]["validated_residual"])
        self.assertEqual(rows["SUPPLY"]["decision_basis_expected_usd"], rows["SUPPLY"]["inherent"]["expected_usd"])
        self.assertEqual(packet["summary"]["designs_returned"], 4)
        self.assertEqual(packet["summary"]["open_remediations"], 4)
        self.assertIn("Pending validation", dashboard(packet))

    def test_exception_never_substitutes_for_validation(self):
        p = {"expected_usd": 500000}
        kwargs = {"cutoff": date(2026, 12, 20), "tolerance": 100000, "inherent": p, "target": p,
                  "exception": {"expires": date(2026, 12, 21)}}
        self.assertEqual(disposition(**kwargs, validation={"outcome": "pass"})["state"], "time-limited exception")
        self.assertEqual(disposition(**kwargs, validation={"outcome": "insufficient"})["state"], "hold for validation")
