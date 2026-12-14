from copy import deepcopy
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from labs.fedramp20x_assurance import date, sha
from labs.fedramp_class_a import AS_OF, build_report, demo_observations, export, monitoring_observations, sdr_document
from labs.fedramp_schemas import checked_bytes, validators
from labs.governance_crosswalk import build, oscal_component

NOW = date(AS_OF)


class ClassAReportTests(unittest.TestCase):
    def test_all_required_and_selected_ksis_visible_when_evidence_is_missing(self):
        report = build_report(NOW, [])
        rows = report["ksi_matrix"]
        self.assertEqual({r["id"] for r in rows if r["selection"] == "required"},
                         {"KSI-CMT-LMC", "KSI-CNA-RNT", "KSI-SVC-SIN"})
        self.assertEqual(sum(r["selection"] == "selected optional" for r in rows), 5)
        self.assertEqual(len(report["poam"]), 8)
        self.assertEqual(report["gate"], "BLOCKED")

    def test_retest_does_not_hide_failed_history_or_close_the_finding(self):
        report = build_report(NOW, demo_observations(NOW))
        network = next(r for r in report["ksi_matrix"] if r["id"] == "KSI-CNA-RNT")
        self.assertEqual(network["history"]["30"]["failed_days"], 1)
        self.assertEqual(network["history"]["30"]["missing_days"], 28)
        self.assertEqual(network["history"]["365"]["missing_days"], 363)
        self.assertFalse(network["history"]["365"]["operational_history"])
        self.assertEqual(network["status"], "fixture_pass")
        self.assertEqual(len(report["poam"]), 1)
        self.assertEqual(report["poam"][0]["retest"]["sha256"], network["latest_sha256"])
        self.assertEqual(report["poam"][0]["closure"], "pending_independent_review")
        self.assertFalse(report["authorized"])
        self.assertEqual(report["gate"], "BLOCKED")

    def test_corrupt_duplicate_future_and_incomplete_evidence_rejected(self):
        rows = demo_observations(NOW)
        record = deepcopy(rows[0]["record"])
        record["observed_at"] = "2027-01-01T00:00:00Z"
        incomplete = deepcopy(rows[0]["record"])
        incomplete["checks"].pop(next(iter(incomplete["checks"])))
        for evidence, error in (
            ([{"record": record, "sha256": "0" * 64}], "Invalid"),
            (rows + [rows[0]], "Duplicate"),
            ([{"record": record, "sha256": sha(record)}], "Future"),
            ([{"record": incomplete, "sha256": sha(incomplete)}], "Boolean"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                build_report(NOW, evidence)

    def test_monitor_distinguishes_stale_missing_failed_and_retested(self):
        report = build_report(NOW, monitoring_observations(NOW))
        self.assertEqual(report["monitoring_counts"], {
            "stale": 1, "missing": 1, "failed": 1, "fixture_pass": 5,
        })
        rows = {row["status"]: row for row in report["ksi_matrix"]}
        self.assertEqual(rows["stale"]["freshness"]["age_seconds"], 86400)
        self.assertIsNone(rows["missing"]["freshness"]["age_seconds"])
        self.assertTrue(rows["failed"]["freshness"]["fresh"])
        self.assertEqual(len(report["poam"]), 4)
        self.assertEqual(report["gate"], "BLOCKED")

    def test_wrong_schema_bytes_block_validation(self):
        for key in ("sdr", "common", "oscal"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "schema digest"):
                checked_bytes(key, b"{}")


@unittest.skipUnless(os.environ.get("FEDRAMP_SCHEMA_DIR"), "pinned schemas were not prepared")
class OfficialSchemaTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(os.environ["FEDRAMP_SCHEMA_DIR"])

    def test_export_validates_both_documents_and_keeps_review_pending(self):
        with TemporaryDirectory() as temporary:
            output = Path(temporary) / "package"
            index_path = os.environ.get("FEDRAMP_SHARED_AWS_INDEX")
            source = json.loads(Path(index_path).read_text(encoding="utf-8")) if index_path else None
            report = build_report(NOW, demo_observations(NOW), source)
            export(output, self.directory, report)
            receipt = json.loads((output / "schema-validation.json").read_text(encoding="utf-8"))
            for name, filename in (("sdr", "sdr-synthetic.json"), ("oscal", "oscal-component-synthetic.json")):
                self.assertEqual(receipt["validated"][name]["document_sha256"],
                                 sha(json.loads((output / filename).read_text(encoding="utf-8"))))
            if source:
                self.assertEqual(report["shared_aws_index"]["sha256"], source["sha256"])
                self.assertFalse(report["shared_aws_index"]["counts_toward_fixture_checks"])
                source["record"]["aws_api_calls"] = 1
                with self.assertRaisesRegex(ValueError, "intact synthetic"):
                    build_report(NOW, [], source)
            self.assertEqual(receipt["independent_verification"], "pending")

    def test_sdr_invalid_uri_and_missing_required_field_fail(self):
        docs = validators(self.directory)
        payload = sdr_document(build_report(NOW, []))
        payload["certificationPackageOverviewUri"] = "relative/path"
        self.assertFalse(docs["sdr"].is_valid(payload))
        del payload["fedRampRequirements"]
        self.assertIn("required", {e.validator for e in docs["sdr"].iter_errors(payload)})

    def test_oscal_unicode_token_pattern_is_enforced(self):
        validator = validators(self.directory)["oscal"]
        document = oscal_component(build(NOW))
        prop = document["component-definition"]["components"][0]["props"][0]
        prop["name"] = "évidence"
        validator.validate(document)
        prop["name"] = "7evidence"
        self.assertFalse(validator.is_valid(document))

    def test_invalid_oscal_is_rejected(self):
        docs = validators(self.directory)
        self.assertFalse(docs["oscal"].is_valid({"component-definition": {}}))


if __name__ == "__main__":
    unittest.main()
