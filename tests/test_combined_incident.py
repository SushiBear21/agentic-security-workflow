import json
import os
from pathlib import Path
import unittest

from tower.combined_incident import assemble, endpoint_evidence
from tower.portfolio_drills import incident_drill


class CombinedIncidentTests(unittest.TestCase):
    def test_unhealthy_recovery_blocks_resume(self):
        with self.assertRaisesRegex(ValueError, "recovery criteria"):
            assemble({}, {}, {"stable_route_verified": False}, "fixture")

    @unittest.skipUnless(os.environ.get("ENDPOINT_CHECKOUT"), "pinned endpoint checkout not provided")
    def test_actual_workbench_and_model_recovery(self):
        detection = incident_drill()
        endpoint = endpoint_evidence(Path(os.environ["ENDPOINT_CHECKOUT"]))
        report = assemble(endpoint, detection, incident_drill(), "fixture")
        self.assertEqual(endpoint["events_ingested"], 7)
        self.assertEqual(endpoint["case_timeline_events"], 3)
        self.assertEqual(endpoint["unapproved_actions_denied"], 2)
        self.assertEqual(endpoint["endpoint_final_state"], "connected")
        self.assertEqual(report["timeline"][-1]["stage"], "resume")
        self.assertGreaterEqual(report["detection_to_containment_seconds"], 0)
        self.assertGreaterEqual(report["containment_to_validated_recovery_seconds"], 0)
        self.assertEqual(report["post_incident_review"]["retest"],
                         {"duplicate_events": 7, "new_cases": 0})
        self.assertEqual(json.loads(json.dumps(report))["commander"], "Fixture incident commander")
