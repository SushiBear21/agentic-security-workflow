from copy import deepcopy
from tempfile import TemporaryDirectory
import unittest

from app.workflow import digest
from labs.integrated_assurance import exercise
from labs.reference_architecture import AWS_REVISION, architecture
from labs.reperform_assurance import review
from labs.vendor_investment import allocation, vendor_review


class ArchitectureProgramTests(unittest.TestCase):
    def test_reference_requires_pinned_plan_and_runtime_evidence(self):
        source = {"revision": AWS_REVISION, "aws_api_calls": 0,
                  "design_checks": [{"control": control} for control in ("AC-3", "SC-7", "AU-2")]}
        conmon = {"record": source, "sha256": digest(source)}
        runtime = {"gates": {"authorization": True}, "production_authorized": False}
        report = architecture(conmon, runtime, {"passed": 4, "failed": 0, "errored": 0})
        self.assertEqual(len(report["trust_boundary_cases"]), 6)
        self.assertEqual(len(report["account_roles"]), 4)
        with self.assertRaises(ValueError):
            architecture(conmon, runtime, {"passed": 3, "failed": 1, "errored": 0})
        conmon["record"]["revision"] = "unverified"
        with self.assertRaises(ValueError):
            architecture(conmon, runtime, {"passed": 4, "failed": 0, "errored": 0})

    def test_separate_reviewer_detects_an_altered_audit(self):
        with TemporaryDirectory() as temp:
            runtime = exercise(temp)
        rag = {"cases": [{"actual": "rejected", "expected": "rejected", "fixture_model_calls": 0,
                          "expected_fixture_model_calls": 0}] * 7}
        source = {"runtime_sha256": digest(runtime), "rag_evaluation_sha256": digest(rag)}
        self.assertTrue(all(review(runtime, source, rag, {})["observed"].values()))
        altered = deepcopy(runtime)
        altered["authorization"]["audit"][0]["outcome"] = "changed"
        source["runtime_sha256"] = digest(altered)
        with self.assertRaisesRegex(ValueError, "audit integrity"):
            review(altered, source, rag, {})

    def test_vendor_gate_cannot_be_overridden_by_lower_cost(self):
        result = vendor_review({"vendor_review": {"decision": "hold"}})
        self.assertFalse(result["supplier_scores"][1]["eligible_for_review"])
        self.assertEqual(result["preferred_for_review"], "Fixture A")
        self.assertEqual(result["lower_risk_annual_premium_usd"], 60000)

    def test_investment_respects_dependency_and_budget(self):
        self.assertEqual(allocation(680000)["capabilities"], ["data", "evidence", "identity"])
        self.assertEqual(allocation(680000)["risk_points_addressed"], 33)
        self.assertEqual(allocation(470000)["capabilities"], ["evidence", "identity"])
        self.assertEqual(allocation(1000)["capabilities"], [])
