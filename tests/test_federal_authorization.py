import unittest

from labs.federal_authorization import AS_OF, fixtures, monitor, normalize, package


class AuthorizationTests(unittest.TestCase):
    def test_synthetic_readiness_and_findings(self):
        reports = package(fixtures(), AS_OF)
        self.assertEqual(reports["monitoring"]["counts"], {"pass": 2, "stale": 1, "missing": 5, "fail": 2})
        self.assertEqual(len(reports["poam"]), 8)
        self.assertEqual(reports["ato-decision"]["open_govcloud_findings"], 7)
        self.assertFalse(reports["ato-decision"]["authorized_to_operate"])

    def test_fresh_pass_does_not_hide_another_resource_failure(self):
        rows = fixtures()
        rows.append({**rows[2], "payload": {**rows[2]["payload"], "ComplianceResourceId": "second-resource",
                                            "ComplianceType": "COMPLIANT"}})
        result = monitor(rows, AS_OF)
        sc7 = next(row for row in result["rows"] if row["id"] == "AWS-SC-7")
        self.assertEqual(sc7["state"], "fail")
        self.assertEqual(len(sc7["samples"]), 2)

    def test_inactive_finding_supplies_no_affirmative_assurance(self):
        record = fixtures()[-1]
        record["payload"]["state"] = "INACTIVE"
        self.assertEqual(normalize(record)["state"], "unverified")

    def test_future_and_duplicate_evidence_are_rejected(self):
        rows = fixtures()
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            monitor(rows + [rows[0]], AS_OF)
        rows[0]["payload"]["OrderingTimestamp"] = "2026-12-22T12:00:00+00:00"
        with self.assertRaisesRegex(ValueError, "Future"):
            monitor(rows, AS_OF)
