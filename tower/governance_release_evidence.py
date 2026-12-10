"""Map executed synthetic MCP and AWS drill evidence to a lab release decision."""
import argparse
from collections import Counter
from datetime import datetime, timedelta
import json
from pathlib import Path
import subprocess

from app.workflow import digest
from tower.ai_governance_evidence import EVALUATION_CRITERIA, RISK_REGISTER, build
from tower.mcp_identity_lab import MCPIdentityLab, AccessError
from tower.portfolio_drills import DEMO_TIME, ROOT, audit_guardrails, fedramp_drill

AS_OF = DEMO_TIME + timedelta(hours=26)
MAPPINGS = {
    "identity": ("MEASURE 2.7", "Identity Security", "Exercise least privilege and lifecycle enforcement."),
    "change": ("GOVERN 1.5", "Release Engineering", "Verify the exact-request and separate approver gates."),
    "monitoring": ("MANAGE 4.1", "Cloud Security", "Replay AWS-only configuration drift and remediation."),
}


def identity_retest():
    lab = MCPIdentityLab()
    operator = lab.issue_credential("lab-executor", ["ticket:create"], now=100)
    approver = lab.issue_credential("lab-approver", ["approval:grant"], now=100)
    request = {"request_id": "REQ-POLICY", "finding_id": "SEC-001", "summary": "Synthetic release review"}
    receipt = lab.approve(approver, "lab-executor", "ticket.create", request, now=101)
    results = {}
    for name, payload in (("altered", dict(request, summary="Changed review")),
                          ("approved", request), ("replayed", request)):
        try:
            lab.call_tool("ticket.create", payload, operator, receipt, now=102)
        except AccessError:
            results[name] = "DENY"
        else:
            results[name] = "ALLOW"
    return {"outcomes": results, "effect_count": len(lab.tickets()), "audit": lab.audit()}


def package_evidence(source, revision, observed_at, passed, observation):
    record = {"source": source, "revision": revision, "schema_version": 1,
              "observed_at": observed_at.isoformat(), "passed": passed, "observation": observation}
    return {"record": record, "sha256": digest(record)}


def assess(rows, prior, as_of=AS_OF):
    status_rows, exceptions = [], []
    for key, (outcome, owner, rationale) in MAPPINGS.items():
        row = rows.get(key)
        status = "missing"
        if row is not None:
            try:
                record = row["record"]
                measured = datetime.fromisoformat(record["observed_at"])
                if digest(record) != row["sha256"] or record["schema_version"] != 1:
                    status = "invalid"
                elif measured > as_of:
                    status = "invalid"
                elif as_of - measured > timedelta(hours=24):
                    status = "stale"
                else:
                    status = "pass" if record["passed"] is True else "failed"
            except (KeyError, TypeError, ValueError):
                status = "invalid"
        state = {"evidence_id": key, "outcome": outcome, "owner": owner, "rationale": rationale,
                 "status": status, "evidence_sha256": row.get("sha256") if isinstance(row, dict) else None}
        status_rows.append(state)
        if status != "pass":
            exceptions.append({
                "id": f"LAB-EX-{key.upper()}", "evidence_id": key, "outcome": outcome,
                "owner": owner, "due": (as_of + timedelta(days=7)).date().isoformat(),
                "disposition": "open", "reason": status,
                "mitigation": "Hold lab recommendation and repeat the mapped evidence check",
                "retest": "pending", "override_permitted": False,
            })
    decision_record = {
        "technical_gate": "BLOCKED" if exceptions else "LAB_ELIGIBLE",
        "deployment_state": prior["release_status"], "human_release_decision": "pending",
        "authorization": False, "reviewer": None, "mappings": status_rows, "exceptions": exceptions,
        "input_set_sha256": digest(rows), "governance_decision_sha256": digest(prior),
    }
    return {**decision_record, "decision_sha256": digest(decision_record)}


def generate(output, revision):
    output.mkdir(parents=True, exist_ok=False)
    baseline_dir = output / "governance-baseline"
    build(baseline_dir)
    # Read only the baseline artifacts emitted by the existing evidence generator.

    def load(name):
        return json.loads((baseline_dir / name).read_text(encoding="utf-8"))

    original = load("mcp_identity_audit.json")
    release = load("release_decision.json")
    observations = {key: value["outcome"] for key, value in original["observations"].items()}
    expected_identity = {
        "allowed_read": "ALLOW", "denied_wrong_role": "DENY", "expired_credential": "DENY",
        "revoked_credential": "DENY", "unapproved": "DENY", "approved": "ALLOW",
        "replayed_approval": "DENY", "revoked_approval": "DENY",
    }
    retest = identity_retest()
    policy = json.loads((ROOT / "infra/landing-zone/guardrails.json").read_text(encoding="utf-8"))
    trail = fedramp_drill(audit_guardrails(policy))
    current = trail["evidence"]["retest"]["assessment"]["checks"]
    drift = trail["evidence"]["drift"]["assessment"]["checks"]
    good = {
        "identity": package_evidence("governance-baseline/mcp_identity_audit.json", revision, AS_OF,
                                     observations == expected_identity, observations),
        "change": package_evidence("exact-request MCP retest", revision, AS_OF,
            retest["outcomes"] == {"altered": "DENY", "approved": "ALLOW", "replayed": "DENY"}
            and retest["effect_count"] == 1, retest),
        "monitoring": package_evidence("tower.portfolio_drills: AWS remediation retest", revision,
                                       AS_OF, all(c["state"] == "pass" for c in current), current),
    }
    blocked = {
        "change": package_evidence("expired observation copy (fixture)", revision,
                                  AS_OF - timedelta(hours=25), True, retest["outcomes"]),
        "monitoring": package_evidence("tower.portfolio_drills: AWS drift", revision,
                                       AS_OF, all(c["state"] == "pass" for c in drift), drift),
    }
    report = {
        "scope": "synthetic AWS-only governance and MCP evidence",
        "as_of": AS_OF.isoformat(), "risk_register": RISK_REGISTER,
        "evaluation_criteria": EVALUATION_CRITERIA, "baseline_release": release,
        "cases": {name: {"evidence": rows, "decision": assess(rows, release)}
                  for name, rows in (("retested", good), ("blocked", blocked))},
    }
    with (output / "lab-release-evidence.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = generate(args.output, revision)
    for name, case in report["cases"].items():
        counts = Counter(r["status"] for r in case["decision"]["mappings"])
        print(name, case["decision"]["technical_gate"], dict(counts))


if __name__ == "__main__":
    main()
