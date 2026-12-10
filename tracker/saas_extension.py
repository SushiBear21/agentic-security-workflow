"""Extend the simulated two-product audit packet with AI and privacy requests."""
import argparse
from datetime import timedelta, date
import json
from pathlib import Path

from app.workflow import digest
from tracker.saas_audit import build_packet

CONTROLS = (
    ("SAAS-ER-06", "ISO/IEC 42001", "A-AI-IMPACT", "Product A AI System Owner",
     "AI impact assessment must identify the affected population, intended use, oversight and residual risks.",
     "Impact assessment scope and sign-off are reviewed quarterly and after a material change."),
    ("SAAS-ER-07", "ISO/IEC 27701", "B-PRIVACY", "Product B Privacy Owner",
     "A processing inventory and ownership decision support the privacy assessment.",
     "Inventory scope and retention evidence are reviewed quarterly and after a material change."),
)


def conmon_link(envelope, audit):
    report = envelope["record"]
    if envelope["sha256"] != digest(report) or report["schema"] != "portfolio-aws-evidence-v1":
        raise ValueError("Invalid shared AWS evidence index")
    retest = report["remediation_retest"]
    request = next(row for row in audit["requests"] if row["id"] == "SAAS-ER-03")
    expected = [(entry["evidence"]["id"], entry["result"]) for entry in request["sample"]]
    observed = [(entry["id"], entry["outcome"]) for entry in retest["evidence"]]
    if retest["finding"]["id"] != audit["findings"]["SAAS-F01"]["source"] or observed != expected:
        raise ValueError("Shared AWS retest does not reconcile to the audit sample")
    return {"revision": report["revision"], "sha256": envelope["sha256"],
            "request": request["id"], "finding": "SAAS-F01",
            "retest_evidence_ids": [key for key, _ in observed],
            "independent_review": "pending", "source_class": "synthetic fixture"}


def extend(shared_aws=None):
    packet = build_packet()
    period = packet["period"]
    due = (date.fromisoformat(period["end"]) + timedelta(days=7)).isoformat()
    assessment = {
        "id": "SYN-AI-IMPACT-01", "period": period, "product": "Product A",
        "intended_use": "Summarize fictional evidence for an analyst",
        "affected_population": "Illustrative evidence contributors and reviewers",
        "risk": "An inaccurate summary could misdirect a review",
        "oversight": "Reviewer validates citations and approves action independently",
        "residual_risk": "Decision remains pending until coverage and fallback are reviewed",
        "source_class": "authored synthetic sample", "approval": None,
    }
    props = [
        ("insufficient", 1, [assessment], "SAAS-G04",
         "AI impact and residual risk could be accepted without authority.",
         "The fixture has a draft impact assessment and no recorded sign-off.",
         "Assess the draft and capture a reviewer decision tied to the exact revision."),
        ("missing", None, [], "SAAS-G05",
         "The owner may miss personal-data processing or retention obligations.",
         "The fixture has no application-side processing inventory or retention test.",
         "Assemble the fictional inventory, assign ownership and sample the retention test."),
    ]
    for control, sample in zip(CONTROLS, props, strict=True):
        ident, framework, key, owner, rationale, cadence = control
        status, population, evidence, finding, impact, cause, action = sample
        packet["requests"].append({
            "id": ident, "framework": framework, "control": key, "period": period,
            "due": due, "owner": owner, "rationale": rationale, "review_cadence": cadence,
            "status": status, "population": population, "sample": evidence, "finding": finding,
            "inheritance": "product-specific; shared CloudTrail does not prove this control",
        })
        packet["findings"][finding] = {
            "impact": impact, "root_cause": cause, "owner": owner, "action": action,
            "retest": "pending", "closure": "pending",
        }
    packet["shared_aws_reconciliation"] = (conmon_link(shared_aws, packet) if shared_aws is not None
                                           else {"state": "shared index was not supplied"})
    packet["review"]["scope"] = "Selected themes for a simulated readiness exercise"
    return packet


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--shared-aws-index", type=Path)
    args = parser.parse_args()
    source = json.loads(args.shared_aws_index.read_text(encoding="utf-8")) if args.shared_aws_index else None
    packet = extend(source)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(packet, stream, indent=2)
        stream.write("\n")
    print(f"{len(packet['requests'])} requests and {len(packet['findings'])} findings")


if __name__ == "__main__":
    main()
