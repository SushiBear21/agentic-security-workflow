import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from labs.operating_pilot import fixture, review_packet, WORKSTREAMS


class PilotTests(unittest.TestCase):
    def test_all_seven_fixture_routes(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            packet = review_packet(fixture(root), root)
            self.assertEqual(len(packet["workstreams"]), 7)
            self.assertTrue(all(row["state"] == "rehearsal passed" for row in packet["workstreams"]))
            self.assertFalse(packet["deployment_authorized"])

    def test_missing_evidence_and_failed_check_remain_held(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            request = fixture(root)
            record = request["records"]["secure_ai_deployment"]
            record["artifacts"].pop()
            record["checks"]["rollback_verified"] = False
            row = review_packet(request, root)["workstreams"][0]
            self.assertEqual((row["state"], row["missing"], row["failed"]),
                             ("hold", ["workload-identity"], ["rollback_verified"]))

    def test_changed_bytes_are_rejected(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            request = fixture(root)
            path = request["records"]["secure_ai_deployment"]["artifacts"][0]["file"]
            (root / path).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                review_packet(request, root)

    def test_operating_scope_and_review_stay_pending(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            packet = review_packet({"mode": "operating", "records": {}}, root)
            self.assertEqual({row["id"] for row in packet["workstreams"]}, set(WORKSTREAMS))
            self.assertTrue(all(row["state"] == "awaiting evidence" for row in packet["workstreams"]))
            self.assertFalse(packet["external_review_accepted"])


if __name__ == "__main__":
    unittest.main()
