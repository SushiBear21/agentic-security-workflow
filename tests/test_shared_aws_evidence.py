import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from app.workflow import digest
from tower.shared_aws_evidence import index


class SharedAwsEvidenceTests(unittest.TestCase):
    def test_links_and_lifecycle(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)
            report = index(path, "a" * 40)
            saved = json.loads((path / "shared-aws-index.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["sha256"], digest(saved["record"]))
        self.assertEqual(report["configuration_counts"], {"pass": 5, "fail": 1, "stale": 2})
        self.assertEqual(report["asset_freshness"], {"current": 1, "stale": 1, "missing": 1})
        si2 = next(row for row in report["control_links"] if row["control"] == "SI-2")
        self.assertIn("SYN-003", si2["poam_ids"])
        self.assertEqual([e["outcome"] for e in report["remediation_retest"]["evidence"]],
                         ["fail", "pass"])
        self.assertEqual(report["aws_api_calls"], 0)
