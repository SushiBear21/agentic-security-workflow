import json
import os
from pathlib import Path
import unittest

from tracker.saas_extension import extend


class SaasExtensionTests(unittest.TestCase):
    def test_requests_findings_and_independent_dispositions(self):
        packet = extend()
        self.assertEqual(len(packet["requests"]), 7)
        self.assertEqual(len(packet["findings"]), 6)
        ai, privacy = packet["requests"][-2:]
        self.assertEqual(ai["status"], "insufficient")
        self.assertEqual(privacy["status"], "missing")
        self.assertIsNone(ai["sample"][0]["approval"])
        self.assertEqual(packet["findings"][ai["finding"]]["closure"], "pending")
        self.assertEqual(packet["review"]["owner_signoff"], "pending")

    @unittest.skipUnless(os.environ.get("SHARED_AWS_INDEX"), "generated AWS index not provided")
    def test_reconcile_generated_aws_index(self):
        source = json.loads(Path(os.environ["SHARED_AWS_INDEX"]).read_text(encoding="utf-8"))
        link = extend(source)["shared_aws_reconciliation"]
        self.assertEqual(link["retest_evidence_ids"], ["SYN-003-BEFORE", "SYN-003-RETEST"])
        source["record"]["remediation_retest"]["evidence"][1]["outcome"] = "fail"
        with self.assertRaisesRegex(ValueError, "Invalid shared AWS evidence"):
            extend(source)
