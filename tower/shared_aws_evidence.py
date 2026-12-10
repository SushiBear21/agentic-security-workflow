"""Index the synthetic AWS design and ConMon evidence for review."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess

from app.workflow import digest
from tower.fedramp_conmon import FIXTURE, build, verify
from tower.portfolio_drills import audit_guardrails, fedramp_drill

ROOT = Path(__file__).resolve().parents[1]
DESIGN = (
    "infra/landing-zone/main.tf",
    "infra/landing-zone/guardrails.json",
    "infra/landing-zone/tests/architecture.tftest.hcl",
    "infra/landing-zone/.terraform.lock.hcl",
)


def index(output, revision, root=ROOT):
    conmon = output / "conmon"
    build(conmon, "2026-11-20", root / FIXTURE.relative_to(ROOT), root)
    verify(conmon)

    def read(name):
        return json.loads((conmon / name).read_text(encoding="utf-8"))

    monthly = read("monthly-report.json")
    poam = read("poam.json")["items"]
    controls = read("control-mappings.json")["controls"]
    conmon_index = read("evidence-index.json")
    policy_path = root / DESIGN[1]
    guardrail = audit_guardrails(json.loads(policy_path.read_text(encoding="utf-8")))
    record = fedramp_drill(guardrail)
    states = Counter()
    check_rows = []
    for stage, evidence in record["evidence"].items():
        for check in evidence["assessment"]["checks"]:
            state = "stale" if "stale_or_future_observation" in check["reasons"] else check["state"]
            states[state] += 1
            check_rows.append({"stage": stage, "state": state,
                "indicator": check["indicator"], "reasons": check["reasons"],
                "evidence_sha256": evidence["assessment"]["observation_sha256"],
                "control": "AU-2" if check["indicator"] == "KSI-MLA-LET" else "CA-7",
            })
    findings = {r["id"]: r for r in poam}
    si2 = findings["SYN-003"]
    report = {
        "schema": "portfolio-aws-evidence-v1", "revision": revision,
        "environment": "commercial AWS design, offline synthetic evidence",
        "aws_api_calls": 0, "independent_review": "pending",
        "sources": [{"path": path, "sha256": hashlib.sha256((root / path).read_bytes()).hexdigest()}
                    for path in DESIGN],
        "design_checks": [
            {"type": "mock_plan_procedure", "control": "AC-3",
             "scope": "Cross-account read-only prefix and operator account restriction",
             "run": ["plan_segmented_workload", "reject_wrong_account_audit_operator"]},
            {"type": "mock_plan_procedure", "control": "SC-7",
             "scope": "Private subnet, no custom routes, client-to-service TCP 443",
             "run": ["plan_segmented_workload"]},
            {"type": "mock_plan_procedure", "control": "AU-2",
             "scope": "Organization CloudTrail configuration and workload OU attachment",
             "run": ["plan_organization_guardrails"]},
        ],
        "guardrail_exercise": guardrail, "configuration_observations": record["evidence"],
        "configuration_evaluations": check_rows, "configuration_counts": dict(states),
        "asset_freshness": {"current": monthly["metrics"]["assets_with_current_fixture_observation"],
                            "stale": monthly["metrics"]["assets_with_stale_fixture_observation"],
                            "missing": monthly["metrics"]["assets_without_fixture_observation"]},
        "monitoring_schedule": {
            "configuration": {"cadence": "daily", "freshness_hours": 24, "owner": "Cloud Security"},
            "asset_evidence": {"cadence": "monthly", "freshness_days": 30, "owner": "Vulnerability Management"},
        },
        "control_links": [{"control": row["control"], "owner": row["owner"], "gap": row["gap"],
                           "source_paths": row["references"],
                           "poam_ids": [f["id"] for f in poam if f["control"] == row["control"]]}
                          for row in controls],
        "remediation_retest": {"finding": si2, "evidence": [
            conmon_index["remediation_retests"][si2["retest_evidence_ids"][stage]]
            for stage in ("before", "after")
        ]},
        "package_manifest_sha256": hashlib.sha256((conmon / "manifest.json").read_bytes()).hexdigest(),
    }
    (output / "shared-aws-index.json").write_text(
        json.dumps({"record": report, "sha256": digest(report)}, indent=2) + "\n", encoding="utf-8"
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    args.output.mkdir(parents=True, exist_ok=False)
    report = index(args.output, revision)
    print(json.dumps({key: report[key] for key in ("configuration_counts", "asset_freshness")}, indent=2))


if __name__ == "__main__":
    main()
