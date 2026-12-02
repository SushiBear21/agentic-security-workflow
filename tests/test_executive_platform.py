import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from tower import executive_platform as ex


class ExecutiveTest(unittest.TestCase):
    def setUp(self):
        self.data = ex.validate(json.loads(ex.FIXTURE.read_text()))

    def test_fixture_and_labels(self):
        m=ex.evaluate(self.data)
        self.assertEqual((m["true_positive"],m["false_positive"],m["false_negative"]),(7,0,0))
        self.assertEqual(m["missed_commitments"],0)
        self.assertEqual(m["unsupported_claims_rejected"],4)
        self.assertTrue(all(ex.supported(self.data,c) for c in ex.analyze(self.data)))

    def test_scoped_reads(self):
        rows=ex.scoped_read(self.data,"delivery")
        self.assertEqual({r["id"] for r in rows},{"EX-2","EX-5"})
        self.assertTrue(all(r["dependency_scope_incomplete"] for r in rows))
        self.assertTrue(all(not r["deps"] for r in rows))
        with self.assertRaises(ValueError):
            ex.scoped_read(self.data,"unknown")

    def test_schema_rejections(self):
        for changes in [
            {"synthetic":False},{"schema":True},{"as_of":"2026-99-01"},
            {"unknown":"never accepted"}]:
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                ex.validate({**self.data,**changes})
        for changes in [{"deps":["EX-99"]},{"deps":["EX-2"]},{"risk":True},
                        {"status":"invalid"},{"secret":"fictional-placeholder"},
                        {"id":"EX-2"},{"owner":"untrusted"}]:
            data=deepcopy(self.data)
            data["issues"][0].update(changes)
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                ex.validate(data)

    def test_date_boundaries(self):
        c={(x["issue"],x["claim"]) for x in ex.analyze(self.data)}
        self.assertNotIn(("EX-4","overdue"),c)
        self.assertNotIn(("EX-3","overdue"),c)
        self.assertNotIn(("EX-5","exception_expiring"),c)
        self.assertIn(("EX-4","exception_expired"),c)

    def test_risk_investment(self):
        r={x["issue"]:x for x in ex.investment(self.data,ex.analyze(self.data))}
        self.assertNotIn("EX-3",r)
        self.assertEqual(r["EX-1"]["recommendation"],"hold_for_risk_review")
        self.assertEqual(r["EX-2"]["recommendation"],"hold_for_risk_review")
        self.assertEqual(r["EX-5"]["recommendation"],"consider_pilot")
        self.assertEqual(r["EX-4"]["decision"],"pending_human_review")
        self.assertEqual(r["EX-5"]["source_sha256"],ex.digest(self.data["issues"][4]))

    def test_adoption_roi(self):
        m=ex.transformation(self.data)
        self.assertAlmostEqual(m["training"]["completion_rate"],.6)
        self.assertAlmostEqual(m["training"]["pass_rate_among_completed"],.75)
        self.assertAlmostEqual(m["adoption"]["activation_rate"],2/3)
        self.assertEqual(m["adoption"]["paired_tasks"],0)
        self.assertEqual(len(m["roi_sensitivity"]),9)
        self.assertEqual(m["roi_sensitivity"][0]["gross_annual_capacity_value_usd"],1200)
        self.assertEqual(m["roi_sensitivity"][-1]["gross_annual_capacity_value_usd"],21600)
        self.assertEqual(m["roi_sensitivity"][-1]["roi_fraction"],.8)

    def test_exact_approval_and_replay(self):
        lab=ex.DecisionLab(self.data)
        key=lab.run("propose","lab-requester",{"id":"EX-5"},100)
        self.assertEqual(ex.digest(lab.inspect(key,"lab-approver")),key)
        args={"id":key,"sha256":key}
        for command,actor,bad in [
            ("execute","lab-executor",args),
            ("approve","lab-requester",args),
            ("approve","lab-approver",{**args,"sha256":"0"*64}),
            ("approve","unknown",args),
            ("approve","lab-approver",{**args,"extra":"fictional-placeholder"})]:
            with self.subTest(command=command,actor=actor),self.assertRaises(ValueError):
                lab.run(command,actor,bad,101)
        self.assertEqual(lab.receipt()["mock_ticket_count"],0)
        lab.run("approve","lab-approver",args,102)
        with self.assertRaises(ValueError):
            lab.run("execute","lab-requester",args,103)
        self.assertEqual(lab.run("execute","lab-executor",args,104),"executed")
        with self.assertRaises(ValueError):
            lab.run("execute","lab-executor",args,105)
        receipt=lab.receipt()
        self.assertEqual(receipt["mock_ticket_count"],1)
        self.assertEqual(sum(e["kind"]=="denied" for e in receipt["audit"]),7)
        self.assertNotIn("fictional-placeholder",json.dumps(receipt))
        self.assertNotIn("unknown\"",json.dumps(receipt))

    def test_rejection_and_expiry(self):
        for action,time in [("reject",103),("approve",702)]:
            lab=ex.DecisionLab(self.data)
            key=lab.run("propose","lab-requester",{"id":"EX-5"},100)
            args={"id":key,"sha256":key}
            lab.run(action,"lab-approver",args,102)
            with self.assertRaises(ValueError):
                lab.run("execute","lab-executor",args,time)
            self.assertEqual(lab.receipt()["mock_ticket_count"],0)

    def test_benchmark(self):
        m=ex.benchmark(self.data,4)
        self.assertEqual(m["equal_outputs"],4)
        self.assertEqual(len(m["baseline_seconds"]),4)
        self.assertGreater(m["median_baseline_seconds"],0)

    def test_export(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"report"
            r=ex.build(path)
            self.assertTrue(r["synthetic"])
            manifest=json.loads((path/"manifest.json").read_text())
            for name,sha in manifest.items():
                self.assertEqual(hashlib.sha256((path/name).read_bytes()).hexdigest(),sha)
            self.assertIn("synthetic only",(path/"dashboard.html").read_text())
            with self.assertRaises(FileExistsError):
                ex.build(path)


if __name__=="__main__":
    unittest.main()
