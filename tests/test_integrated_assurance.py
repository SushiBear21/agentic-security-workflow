from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from labs.durable_agent import Ledger
from labs.integrated_assurance import exercise


class IntegratedAssuranceTests(unittest.TestCase):
    def test_integrated_runtime_uses_one_effect_and_preserves_backup(self):
        with TemporaryDirectory() as temporary:
            report = exercise(temporary)
        self.assertTrue(all(report["gates"].values()))
        self.assertEqual(report["authorization"]["effects"], 1)
        self.assertEqual(report["routes"], ["secondary", "secondary", "primary", "offline"])
        self.assertEqual(report["circuit_skips"], 1)

    def test_simultaneous_retries_commit_only_one_effect(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "ledger.sqlite"
            ledger = Ledger(path)
            lease = ledger.issue("A", "review", 100, 125)
            with self.assertRaises(ValueError):
                ledger.issue("B", "review", 100, 120, parent=lease)
            request = {"id": "fixture", "action": "mock_review_ticket", "resource": "review",
                       "lease": lease, "citation_sha256": "a"*64, "cost": 1}
            receipt = ledger.step("request", "A", "workload", request, 101)
            decision = {"id": "fixture", "sha256": receipt["sha256"]}
            self.assertEqual(ledger.step("approve", "B", "reviewer", decision, 102)["state"], "denied")
            self.assertEqual(ledger.step("approve", "A", "reviewer", decision, 102)["state"], "approved")
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: ledger.step("execute", "A", "executor", decision, 103), range(2)))
            self.assertEqual(sorted(row["state"] for row in results), ["denied", "executed"])
            self.assertEqual(ledger.snapshot()["effects"], 1)
