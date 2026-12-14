from copy import deepcopy
import unittest

from labs.delivery_evidence import ci_metrics, delivery_performance, jira_dependencies, release
from labs.operating_metrics import allocate


class DeliveryTests(unittest.TestCase):
    def test_exact_ci_revision_dependencies_and_approval(self):
        revision = "a" * 40
        ci = ci_metrics([{"job_id": 1, "run_id": 2, "started": "2026-12-01T00:00:00Z",
                          "finished": "2026-12-01T00:01:00Z", "checkout": revision,
                          "acceptance_passed": True}])
        self.assertEqual(ci["median_seconds"], 60)
        target = "LAB-1"
        edge = {"type": {"name": "Blocks"}, "inwardIssue": {"key": "LAB-2"}}
        jira = {"issues": [{"key": target, "fields": {"status": {"statusCategory": {"key": "new"}},
                                                      "issuelinks": [edge]}}]}
        deps = jira_dependencies(jira, target)
        self.assertEqual(deps["open_blockers"], ["LAB-2"])
        jira["issues"].append({"key": "LAB-2", "fields": {"status": {"statusCategory": {"key": "done"}},
                                                         "issuelinks": []}})
        deps = jira_dependencies(jira, target)
        request = release(revision, ci, deps)
        self.assertEqual(request["decision"], "hold")
        approval = {"decision": "approve", "request_sha256": request["request_sha256"]}
        self.assertEqual(release(revision, ci, deps, approval)["decision"], "eligible for release review")
        self.assertEqual(release("b" * 40, ci, deps, approval)["decision"], "hold")

    def test_dora_is_empty_without_production_and_reports_missing_recovery(self):
        self.assertIsNone(delivery_performance(None)["metrics"])
        row = {"id": "1", "failed": True, "rework": False,
               "deployed_at": "2026-12-02T00:00:00Z", "commit_at": "2026-12-01T00:00:00Z"}
        source = {"source": "unit-test fixture", "environment": "production",
                  "start": "2026-12-01T00:00:00Z", "end": "2026-12-08T00:00:00Z",
                  "deployments": [row]}
        report = delivery_performance(source)
        self.assertEqual(report["metrics"]["deployment_frequency_per_week"], 1)
        self.assertEqual(report["metrics"]["median_change_lead_seconds"], 86400)
        self.assertIsNone(report["metrics"]["median_failed_deployment_recovery_seconds"])
        self.assertEqual(report["failed_deployments_without_recovery_in_window"], 1)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            delivery_performance(dict(source, deployments=[row, deepcopy(row)]))
        with self.assertRaisesRegex(ValueError, "production"):
            delivery_performance(dict(source, environment="fixture"))


class StaffingTests(unittest.TestCase):
    def test_integer_staffing_uses_priority_and_guards_capacity(self):
        normal = {"id": "A", "planned_fte": 10,
                  "delivery": {"contractor_performance": "on target"}, "recompete": {"months_until_expiry": 16}}
        priority = dict(normal, id="B", delivery={"contractor_performance": "review"})
        result = allocate([normal, priority], 20)
        self.assertEqual([row["recommended"] for row in result["rows"]], [7, 13])
        self.assertGreater(result["priority_points"], result["baseline_priority_points"])
        with self.assertRaisesRegex(ValueError, "feasible"):
            allocate([normal, priority], 13)


if __name__ == "__main__":
    unittest.main()
