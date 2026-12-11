from copy import deepcopy
from importlib.util import find_spec
import unittest

from app.workflow import digest
from labs.forensic_evidence import package, validate
from labs.model_release_assurance import admit, build
from labs.pqc_migration import compatibility, plan


class MigrationTests(unittest.TestCase):
    def test_budget_roadmap_and_pending_deployment(self):
        report = plan({})
        self.assertEqual(report["budget_usd"], 2_205_000)
        self.assertEqual(report["actual_migrations"], 0)
        self.assertEqual(report["inventory"][0]["system"], "GW-TLS")
        self.assertEqual(len(report["roadmap"]), 4)


@unittest.skipUnless(find_spec("cryptography"), "install the dedicated security assurance dependencies")
class CryptoEvidenceTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self.builder = Ed25519PrivateKey.generate()
        self.reviewer = Ed25519PrivateKey.generate()

    def test_signature_and_exact_risk_approval(self):
        model = {"production_authorized": False, "approved_candidate": {"artifacts": [{"name": "fixture"}]}}
        preflight = {"model_supply_sha256": digest(model), "model_rollback_verified": True}
        bom = {"bomFormat": "CycloneDX", "components": [{"type": "file", "name": "fixture"}]}
        scan = {"dependency_versions_recorded": True, "vulnerabilities": [],
                "scanned_dependencies": [{"name": "fixture"}]}
        expected = dict(model_evidence=model, ai_bom=bom, dependency_scan=scan,
                        preflight=preflight, source_revision="a" * 40)
        receipt = build(preflight, model, bom, scan, "a" * 40, self.builder, self.reviewer)
        self.assertTrue(admit(receipt, expected, self.builder.public_key(), self.reviewer.public_key())["admitted_for_loopback"])
        with self.assertRaises(ValueError):
            admit(receipt, expected, self.builder.public_key(), self.builder.public_key())
        with self.assertRaises(ValueError):
            admit(receipt, dict(expected, source_revision="b" * 40), self.builder.public_key(), self.reviewer.public_key())
        modified = deepcopy(receipt)
        modified["manifest"]["candidate_files"][0]["name"] = "unapproved fixture"
        with self.assertRaises(ValueError):
            admit(modified, expected, self.builder.public_key(), self.reviewer.public_key())
        with self.assertRaises(ValueError):
            build(preflight, model, bom, dict(scan, vulnerabilities=[{"id": "synthetic-finding"}]),
                  "a" * 40, self.builder, self.reviewer)

    def test_signed_checkpoint_detects_mutation_and_truncation(self):
        record = {"timeline": [{"stage": "recovery_validated", "at": "2026-12-11T00:00:00Z",
                                "actor": "Fixture", "decision": "Restore", "evidence_sha256": "0"*64}]}
        audit = [{"at": 10, "actor": "fixture", "tool": "read", "authorization_decision": "DENY"}]
        packet = package({"record": record, "sha256": digest(record)}, {"audit": audit, "audit_sha256": digest(audit)},
                         self.reviewer)
        validate(packet, self.reviewer.public_key())
        altered = deepcopy(packet)
        altered["chain"][0]["event"]["decision"] = "Changed"
        with self.assertRaises(ValueError):
            validate(altered, self.reviewer.public_key())
        altered = deepcopy(packet)
        altered["chain"].pop()
        with self.assertRaises(ValueError):
            validate(altered, self.reviewer.public_key())

    def test_real_pqc_primitives(self):
        result = compatibility()
        self.assertEqual(len(result["checks"]), 5)
        self.assertTrue(all(result["checks"].values()))
