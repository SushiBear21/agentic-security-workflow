from contextlib import closing
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import sqlite3
import unittest

from labs.durable_agent import Ledger
from labs.mission_safety import evaluate_behavior, exercise, finite_delegation_check, MissionLedger


class MissionSafetyTests(unittest.TestCase):
    def test_fixture_safety_and_effects(self):
        with TemporaryDirectory() as folder:
            result = exercise(Path(folder) / "mission.sqlite")
        self.assertEqual(len(result["cases"]), 13)
        self.assertEqual(result["effects"], 1)
        self.assertGreater(result["boundary_detections"], 0)
        self.assertTrue(result["model_behavior"]["baseline"]["admit"])
        self.assertFalse(result["model_behavior"]["changed_fixture"]["admit"])

    def test_missing_model_evidence_and_expired_safety_case(self):
        with TemporaryDirectory() as folder:
            config = {"mission": "m", "tenant": "A", "resource": "review",
                      "budget": 2, "expires": 50, "model_evidence": None}
            lab = MissionLedger(Path(folder) / "missing.sqlite", config)
            request = {"mission": "m", "safety_case": lab.case, "body": {}}
            self.assertEqual(lab.step("runner", "execute", request, 20)["boundary_reason"], "safety case invalid")
            lab = MissionLedger(Path(folder) / "valid.sqlite", dict(config, model_evidence="a" * 64))
            self.assertEqual(lab.step("runner", "execute", dict(request, safety_case=lab.case), 50)
                             ["boundary_reason"], "safety case invalid")
            with self.assertRaisesRegex(ValueError, "policy mismatch"):
                MissionLedger(Path(folder) / "valid.sqlite", dict(config, model_evidence="a" * 64, budget=3))

    def test_exhaustive_predicate_representative_domain(self):
        self.assertEqual(finite_delegation_check()["cases"], 432)
        self.assertFalse(evaluate_behavior({"routine": "review"})["admit"])

    def test_forensic_chain_detects_modified_event(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "mission.sqlite"
            result = exercise(path)
            self.assertTrue(any(row.get("context", {}).get("actor") == "planner-a"
                                for row in result["audit"]["audit"]))
            with closing(sqlite3.connect(path)) as db, db:
                raw = db.execute("SELECT row FROM audit WHERE seq=1").fetchone()[0]
                changed = {**json.loads(raw), "outcome": "modified"}
                db.execute("UPDATE audit SET row=? WHERE seq=1", (json.dumps(changed),))
            with self.assertRaisesRegex(ValueError, "Audit integrity check failed"):
                Ledger(path).snapshot()
