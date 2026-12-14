import unittest
from datetime import datetime,timezone,timedelta
from labs.governance_crosswalk import MAPPINGS,build,digest,evaluate,oscal_component
NOW=datetime(2026,12,4,tzinfo=timezone.utc)
def sample():
    return {eid:{"measured_at":"2026-12-03T00:00:00Z","observation":{"fixture":eid},"sha256":digest({"fixture":eid}),"result":"pass"} for *_,eid in MAPPINGS}
class GovernanceTests(unittest.TestCase):
    def test_missing_blocks(self):
        self.assertEqual(build(NOW)["technical_gate"],"BLOCKED")
        self.assertEqual(build(NOW)["metrics"]["missing_or_unverified"],8)
    def test_all_fixture_pass_only_eligible(self):
        x=build(NOW,sample())
        self.assertEqual(x["technical_gate"],"LAB_ELIGIBLE_NOT_APPROVED")
        self.assertEqual(x["human_approval"],"not_provided")
    def test_tamper_blocks(self):
        s=sample();s["EV-AI-01"]["observation"]["fixture"]="changed"
        self.assertEqual(build(NOW,s)["controls"][0]["status"],"integrity_failure")
    def test_stale_blocks(self):
        s=sample();s["EV-PR-01"]["measured_at"]="2026-01-01T00:00:00Z"
        self.assertIn("stale",[x["status"] for x in build(NOW,s)["controls"]])
    def test_future_blocks(self):
        s=sample();s["EV-FI-01"]["measured_at"]="2027-01-01T00:00:00Z"
        self.assertIn("future_dated",[x["status"] for x in build(NOW,s)["controls"]])
    def test_failed_blocks(self):
        s=sample();s["EV-KSI-01"]["result"]="fail"
        self.assertIn("failed",[x["status"] for x in build(NOW,s)["controls"]])
    def test_exception_expiry_escalates(self):
        x=build(NOW,sample(),[{"id":"EX-1","control":"FI-02","opened_at":"2026-11-01T00:00:00Z","expires_at":"2026-12-01T00:00:00Z","repeat_count":2}])
        self.assertEqual(x["metrics"]["escalations"],1)
        self.assertEqual(x["technical_gate"],"BLOCKED")
    def test_oscal_shape_not_certification(self):
        x=oscal_component(build(NOW,sample()))
        self.assertEqual(len(x["component-definition"]["components"]),8)
        self.assertIn("NOT ASSESSED",x["component-definition"]["metadata"]["title"])
if __name__=="__main__":unittest.main()
