import unittest
from tower.practice_simulation import model, decision, evidence
from tower.detection_maturity import normalize, triage, respond, evaluate, fixtures

class PracticeTests(unittest.TestCase):
    def test_portfolio(self):
        r=model()
        self.assertGreater(r["annual_revenue"],25_000_000)
        self.assertEqual(len(r["services"]),5)
        self.assertEqual(r["total_fte"],100)
        self.assertTrue(0<r["gross_margin"]<1)
        self.assertTrue(all(0<=x["utilization"]<=1 for x in r["services"]))
    def test_sensitivity(self):
        self.assertLess(model(rate_delta=-.05)["annual_revenue"],model()["annual_revenue"])
        self.assertLess(model(labor_inflation=.1)["gross_margin"],model()["gross_margin"])
        self.assertGreater(model(renewal_delta=-.1)["renewal_at_risk"],model()["renewal_at_risk"])
        with self.assertRaises(ValueError): model(rate_delta=2)
    def test_approval(self):
        self.assertFalse(decision("approve_reallocation")["executed"])
        self.assertTrue(decision("approve_reallocation",{"action":"approve_reallocation","approved":True,"reviewer":"synthetic CFO"})["approved_for_simulation"])
        with self.assertRaises(ValueError): decision("wire_funds")
    def test_evidence_deterministic(self):
        self.assertEqual(evidence(),evidence())

class DetectionTests(unittest.TestCase):
    def test_metrics(self):
        r=evaluate()
        self.assertEqual(sum(r["confusion_matrix"].values()),32)
        self.assertEqual(len(r["source_coverage"]),4)
        self.assertLess(r["automation"]["mttr_minutes"],r["baseline"]["mttr_minutes"])
        self.assertEqual(r,evaluate())
    def test_negative(self):
        with self.assertRaises(ValueError): normalize({"source":"unknown"})
        with self.assertRaises(ValueError): evaluate(fixtures()+[fixtures()[0]])
    def test_approval_replay(self):
        c=triage(fixtures()[0])
        tokens=set()
        self.assertFalse(respond(c)["executed"])
        approval={"case_id":c["event"]["uid"],"action":"simulate_containment","approved":True,"reviewer":"synthetic IC","token":"synthetic-once"}
        self.assertTrue(respond(c,approval,tokens)["simulated_containment"])
        self.assertEqual(respond(c,approval,tokens)["reason"],"approval replay denied")
        self.assertFalse(respond(c,{**approval,"case_id":"wrong"},tokens)["executed"])
if __name__=="__main__": unittest.main()
