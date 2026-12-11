"""Cross-account reference design and reviewable trust-boundary checks."""
from app.workflow import digest

AWS_REVISION = "b96b2d325bc0b2fbdda2dedf4a277b206d06a000"
ACCOUNTS = {
    "organization": "Account and organizational guardrail ownership",
    "security": "Read-only review and configuration aggregation",
    "archive": "Durable storage for organization audit records",
    "workload": "Private AI gateway, tenant data and bounded execution",
}
ROUTES = {
    ("organization", "archive", "trail:deliver"): "organization audit principal",
    ("security", "archive", "evidence:read"): "scoped audit reader",
    ("workload", "workload", "model:invoke"): "identity, authorization and classifier",
}
ADRS = [
    {"id": "ADR-01", "decision": "Separate security review, archive and workload accounts",
     "alternative": "Single account", "tradeoff": "Additional account coordination for narrower trust",
     "control": "AC-3", "rollback": "Restore only the last reviewed role and review audit continuity"},
    {"id": "ADR-02", "decision": "Restrict workload ingress and bind model access to workload identity",
     "alternative": "General network ingress", "tradeoff": "Each client needs path and role validation",
     "control": "SC-7", "rollback": "Stop expansion and restore the approved access configuration"},
    {"id": "ADR-03", "decision": "Keep the organization audit archive outside the workload account",
     "alternative": "Workload-owned audit store", "tradeoff": "Separate custody and lifecycle ownership",
     "control": "AU-2", "rollback": "Preserve previous trail and archive policies until delivery is independently verified"},
]


def architecture(conmon, runtime, terraform_summary):
    aws = conmon["record"]
    controls = {item["control"] for item in aws["design_checks"]}
    if (conmon["sha256"] != digest(aws) or aws["revision"] != AWS_REVISION or aws["aws_api_calls"] != 0
            or not {row["control"] for row in ADRS} <= controls):
        raise ValueError("Expected the pinned offline AWS evidence and selected control checks")
    passed = terraform_summary.get("passed", 0)
    if passed < 4 or terraform_summary.get("failed") != 0 or terraform_summary.get("errored", 0) != 0:
        raise ValueError("Expected all four pinned mock Terraform plan cases to pass")
    if not all(runtime["gates"].values()) or runtime["production_authorized"] is not False:
        raise ValueError("Expected the isolated runtime rehearsal")
    requests = (
        ("organization", "archive", "trail:deliver", True),
        ("security", "archive", "evidence:read", True),
        ("workload", "workload", "model:invoke", True),
        ("workload", "archive", "evidence:read", False),
        ("security", "workload", "model:invoke", False),
        ("workload", "archive", "evidence:write", False),
    )
    rules = [{"from": origin, "to": target, "operation": operation, "expected_allow": expected,
              "fixture_allowed": (origin, target, operation) in ROUTES}
             for origin, target, operation, expected in requests]
    if any(row["expected_allow"] != row["fixture_allowed"] for row in rules):
        raise ValueError("Trust boundary route does not match the reference matrix")
    return {
        "scope": "AWS reference architecture and isolated runtime rehearsal",
        "source": "https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/architecture.html",
        "account_roles": ACCOUNTS, "trust_boundary_cases": rules, "architecture_decisions": ADRS,
        "pinned_terraform_revision": AWS_REVISION, "mock_plan_passes": passed,
        "aws_index_sha256": conmon["sha256"], "runtime_sha256": digest(runtime),
        "deployment_tracks": {
            "executed": "Mocked AWS Terraform plan checks and a non-root local container",
            "pending": "Approved real AWS environment, effective permissions, logging delivery and rollback",
        },
    }
