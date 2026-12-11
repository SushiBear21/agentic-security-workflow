"""Link simulated trust, transformation and assurance decisions to exact input evidence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from app.workflow import digest
from labs.integrated_assurance import exercise

THREATS = (
    {"boundary": "RAG and data", "risk": "cross-tenant context", "control": "tenant selection and restricted-content denial",
     "gate": "privacy", "remaining": "Verify multi-worker isolation and deletion in production"},
    {"boundary": "agent, MCP and identity", "risk": "approval misuse", "control": "separate role and exact digest",
     "gate": "policy_regression", "remaining": "Pin independently authenticated approver and federated identity"},
    {"boundary": "model provider", "risk": "dependency outage or drift", "control": "cooldown and policy-bound fallback",
     "gate": "routing_drift", "remaining": "Exercise live capacity and operator failover"},
    {"boundary": "storage and infrastructure", "risk": "loss of decision ledger", "control": "SQLite backup and exact digest recovery",
     "gate": "database_recovery", "remaining": "Verify recovery at production scale and independent custody"},
)


def customer_trust(audit):
    requests = {row["id"]: row for row in audit["requests"]}
    questions = [
        {"question": "Can the customer verify access and recovery control coverage?",
         "evidence_requests": sorted(requests), "status": "limited fixture evidence"},
        {"question": "Is privacy inventory evidence available?", "evidence_requests": ["SAAS-ER-07"],
         "status": requests["SAAS-ER-07"]["status"]},
        {"question": "Can we disclose independent audit or certification status?", "evidence_requests": [],
         "status": "unsupported; send to customer trust reviewer"},
    ]
    return {
        "scope": "synthetic customer trust packet; disclosure requires independent approval",
        "workpaper_sha256": digest(audit), "questionnaire": questions,
        "findings": [{"id": key, "owner": item.get("owner"), "disposition": item.get("closure")}
                     for key, item in sorted(audit["findings"].items())],
        "vendor_review": {"vendor": "Fictional hosted model supplier", "risk_tier": "high",
                          "requested_evidence": ["data retention terms", "change notification", "subprocessor inventory"],
                          "owner": "Vendor Risk", "decision": "hold acceptance",
                          "follow_up": "Reconcile supplier evidence and record the exception expiry before retest"},
        "disclosure": "Share scoped summary only with held approval", "customer_acceptance": "pending",
    }


def transformation(executive):
    baseline = executive["transformation"]
    options = []
    transition = 6_000
    for row in baseline["roi_sensitivity"]:
        gross = row["gross_annual_capacity_value_usd"]
        operating = row["annual_cost_usd"]
        annual_cash_scenario = gross * .25 - operating
        options.append({
            "adoption_assumption": row["assumed_adoption"], "seconds_saved_assumption": row["assumed_seconds_saved"],
            "annual_capacity_value_usd": gross, "annual_operating_usd": operating,
            "one_time_transition_usd": transition, "annual_net_cash_assumption_usd": annual_cash_scenario,
            "modeled_payback_months": round(transition / annual_cash_scenario * 12, 1)
                                     if annual_cash_scenario > 0 else None,
        })
    return {
        "source_sha256": digest(executive), "synthetic_cohort": baseline["adoption"], "options": options,
        "assumption": "25% of modeled capacity becomes cash savings; no observed cash realization",
        "change_plan": [{"owner": "Enablement", "milestone": "Train pilot cohort and collect workflow feedback"},
                        {"owner": "Product Operations", "milestone": "Measure repeat usage and compare against pilot baseline"},
                        {"owner": "Finance and Sponsor", "milestone": "Review actual costs, controls and realized benefits"}],
        "recommendation": "continue limited pilot",
        "alternatives": [{"option": "scale", "disposition": "requires verified value and control acceptance"},
                         {"option": "pause", "disposition": "required if privacy or security gates regress"}],
        "owner_signoff": "pending", "realized_cash_savings": None,
    }


def controls(runtime, conmon, rag):
    if (conmon["sha256"] != digest(conmon["record"]) or conmon["record"]["aws_api_calls"] != 0
            or rag["unexpected_answers"] or rag["benign_false_blocks"] or rag["live_model_calls"] != 0):
        raise ValueError("Upstream fixture boundary did not pass")
    mappings = (("GOVERN", "AC-3", "policy_regression"), ("MAP", "AC-4", "privacy"),
                ("MEASURE", "CA-7", "routing_drift"), ("MANAGE", "CP-9", "database_recovery"))
    return {
        "selected_mappings": [{"ai_rmf": ar, "sp800_53": nist, "gate": key, "observed": runtime["gates"][key]}
                              for ar, nist, key in mappings],
        "threat_review": [{**row, "rehearsal_passed": runtime["gates"][row["gate"]]} for row in THREATS],
        "risk_review": "Independent reviewer pending for each residual risk",
        "runtime_sha256": digest(runtime), "rag_evaluation_sha256": digest(rag),
        "shared_conmon_sha256": conmon["sha256"], "conmon_links": conmon["record"]["control_links"],
        "conmon_retest": conmon["record"]["remediation_retest"],
        "release_decision": "BLOCKED for production pending operating and approval evidence",
    }


def read(path):
    return json.loads(path.read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("audit", "executive", "conmon", "rag", "output"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--runtime-only", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as work:
        runtime = exercise(work)
    if args.runtime_only:
        print(json.dumps(runtime))
        return
    if not all(getattr(args, name) for name in ("audit", "executive", "conmon", "rag", "output")):
        parser.error("provide all source bundles and a new output directory")
    result = {"runtime": runtime, "trust": customer_trust(read(args.audit)),
              "transformation": transformation(read(args.executive)),
              "evidence": controls(runtime, read(args.conmon), read(args.rag))}
    args.output.mkdir(parents=True, exist_ok=False)
    for name, row in result.items():
        (args.output / f"{name}.json").write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
    hashes = "".join(f"{sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(args.output.iterdir()))
    (args.output / "SHA256SUMS").write_text(hashes, encoding="ascii")
    print(json.dumps({"gates": runtime["gates"], "questions": len(result["trust"]["questionnaire"]),
                      "roi_scenarios": len(result["transformation"]["options"]),
                      "control_mappings": len(result["evidence"]["selected_mappings"])}))


if __name__ == "__main__":
    main()
