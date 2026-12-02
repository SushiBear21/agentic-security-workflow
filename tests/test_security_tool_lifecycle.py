import unittest
import tempfile
from copy import deepcopy
from pathlib import Path
from app.workflow import digest
from tower.core import empty, verify
from tower.security_tool_lifecycle import (
    inventory, reconcile, scorecards, adoption, configuration, target, cost,
    validate, plan, decision, apply, exercise, generate
)

class SecurityToolLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.baseline=configuration()
        self.candidate=target()
        self.migration={"synthetic":True,"eligible":50,"migrated":50,"accepted":True}
        self.proposed=plan(self.baseline,self.candidate,self.migration)

    def test_inventory_and_reconciliation(self):
        rows=inventory()
        self.assertEqual(len(rows),4)
        result=reconcile(rows,{"edr":960})
        self.assertEqual(result[0]["gap"],40)
        self.assertTrue(result[1]["missing"])
        self.assertIsNone(result[1]["gap"])
        with self.assertRaises(ValueError): reconcile(rows,{"edr":1001})
        with self.assertRaises(ValueError): reconcile(rows+[rows[0]],{})

    def test_cost_and_change_set(self):
        self.assertEqual(cost(self.baseline),320000)
        self.assertEqual(cost(self.candidate),315000)
        self.assertEqual(self.proposed["create"],["sase-pilot"])
        self.assertEqual(self.proposed["delete"],["legacy"])
        self.assertEqual(self.proposed["update"],["sase"])

    def test_vendor_score_and_renewal(self):
        s=scorecards(inventory())
        self.assertEqual(s[0]["days_to_renewal"],29)
        self.assertEqual(s[0]["health"],"red")
        self.assertEqual(s[1]["coverage"],.92)
        self.assertEqual(s[3]["sla"],.99)

    def test_adoption(self):
        a=adoption()
        self.assertEqual(a["activation_rate"],.6)
        self.assertEqual(a["retention_rate"],2/3)
        self.assertEqual(a["completion_rate"],.8)

    def test_denied_public(self):
        c=deepcopy(self.candidate)
        c["resources"]["edr"]["public_access"]=True
        with self.assertRaises(ValueError): validate(c)

    def test_denied_permission(self):
        c=deepcopy(self.candidate)
        c["resources"]["edr"]["permissions"]=["admin"]
        with self.assertRaises(ValueError): validate(c)

    def test_denied_budget(self):
        c=deepcopy(self.candidate)
        c["resources"]["edr"]["annual_usd"]+=20000
        with self.assertRaises(ValueError): validate(c)

    def test_denied_scope_and_owner(self):
        c=deepcopy(self.candidate)
        c["scope"]="aws"
        with self.assertRaises(ValueError): validate(c)
        c=deepcopy(self.candidate)
        c["resources"]["edr"]["owner"]="network-security"
        with self.assertRaises(ValueError): validate(c)

    def test_denied_migration(self):
        with self.assertRaises(ValueError): plan(self.baseline,self.candidate,None)
        with self.assertRaises(ValueError): plan(self.baseline,self.candidate,{**self.migration,"migrated":49})

    def test_denied_required_tool(self):
        c=deepcopy(self.candidate)
        del c["resources"]["asset"]
        with self.assertRaises(ValueError): validate(c)

    def test_denied_role(self):
        with self.assertRaises(ValueError):
            decision(empty(),"PLAN-36",self.proposed,"R-03","fixture",approver="requester")

    def test_denied_unapproved_and_rejected(self):
        with self.assertRaises(ValueError): apply(self.baseline,self.proposed,empty(),"missing")
        s,t=decision(empty(),"PLAN-36",self.proposed,"R-03","fixture",approved=False)
        with self.assertRaises(ValueError): apply(self.baseline,self.proposed,s,t)

    def test_expired_drift_and_tamper(self):
        s,t=decision(empty(),"PLAN-36",self.proposed,"R-03","fixture")
        with self.assertRaises(ValueError): apply(self.baseline,self.proposed,s,t,now=702)
        with self.assertRaises(ValueError): apply(self.candidate,self.proposed,s,t)
        p=deepcopy(self.proposed)
        p["candidate"]["resources"]["edr"]["annual_usd"]-=1
        p=plan(self.baseline,p["candidate"],self.migration)
        with self.assertRaises(ValueError): apply(self.baseline,p,s,t)

    def test_approved_and_rollback(self):
        r=exercise()
        self.assertTrue(r["denied_no_effect"])
        self.assertTrue(r["rollback_verified"])
        self.assertEqual(digest(r["baseline"]),digest(r["restored"]))
        self.assertEqual(len(r["audit_state"]["tickets"]),5)
        self.assertEqual(r["annual_savings_usd"],5000)
        self.assertEqual(r["headroom_usd"],15000)
        verify(r["audit_state"])
        verify(r["rollback_state"])

    def test_exports(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"evidence"
            generate(out)
            self.assertEqual({p.name for p in out.iterdir()},
                {"report.json","baseline.json","candidate.json","dashboard.csv","dashboard.md","canonical-json-manifest.json"})
            with self.assertRaises(FileExistsError): generate(out)
