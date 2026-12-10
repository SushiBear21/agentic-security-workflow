import unittest
from datetime import datetime, timezone, timedelta
from labs.fedramp20x_assurance import RULES, assess, run, sha

NOW = datetime(2026, 12, 6, 21, tzinfo=timezone.utc)
def fixtures():
    return {key: {"observed_at": "2026-12-06T20:00:00Z",
                  "observation": {"desired": "enabled", "actual": "enabled"},
                  "sha256": sha({"desired": "enabled", "actual": "enabled"}),
                  "result": "pass"} for key in RULES}
class AssuranceTests(unittest.TestCase):
    def test_missing_fails_closed(self):
        r = run(as_of=NOW)
        self.assertEqual(r["gate"], "BLOCKED")
        self.assertEqual(len(r["poam"]), 3)
    def test_fixtures_are_not_authorization(self):
        r = run(fixtures(), NOW, significant_change=False)
        self.assertEqual(r["gate"], "LAB_ELIGIBLE_NOT_AUTHORIZED")
        self.assertFalse(r["sdr"]["official_schema_validated"])
        self.assertFalse(r["sdr"]["independent_signoff"])
    def test_change_requires_approval(self):
        self.assertEqual(run(fixtures(), NOW)["significant_change"]["deployment_gate"], "BLOCKED")
    def test_stale(self):
        x = fixtures(); x["KSI-IAM-AAM"]["observed_at"] = "2026-11-01T00:00:00Z"
        self.assertEqual(assess(x, NOW)[0]["status"], "stale")
    def test_drift(self):
        x = fixtures(); x["KSI-IAM-AAM"]["observation"]["actual"] = "disabled"
        x["KSI-IAM-AAM"]["sha256"] = sha(x["KSI-IAM-AAM"]["observation"])
        self.assertEqual(assess(x, NOW)[0]["status"], "drift")
    def test_tampering(self):
        x = fixtures(); x["KSI-IAM-AAM"]["observation"]["actual"] = "disabled"
        self.assertEqual(assess(x, NOW)[0]["status"], "tampered")
    def test_future(self):
        x = fixtures(); x["KSI-IAM-AAM"]["observed_at"] = "2027-01-01T00:00:00Z"
        self.assertEqual(assess(x, NOW)[0]["status"], "future")
    def test_failed(self):
        x = fixtures(); x["KSI-IAM-AAM"]["result"] = "fail"
        self.assertEqual(assess(x, NOW)[0]["status"], "failed")
    def test_reproducible_digest(self):
        self.assertEqual(run(fixtures(), NOW)["sha256"], run(fixtures(), NOW)["sha256"])
if __name__ == "__main__":
    unittest.main()
