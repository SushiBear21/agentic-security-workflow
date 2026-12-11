"""Fictional AI procurement and maturity decisions with explicit release constraints."""
from itertools import combinations

REQUIRED = {
    "model_change_notice": "Advance notice and exact version/rollback evidence",
    "data_deletion": "Verified retention terms, deletion exercise and subprocessor inventory",
    "artifact_attestation": "Supplier provenance and integrity verification",
    "incident_notification": "Named notifications, evidence access and incident exercise",
}
SUPPLIERS = (
    ("Fixture A", 410000, 3, {"model_change_notice", "data_deletion", "artifact_attestation", "incident_notification"}),
    ("Fixture B", 280000, 5, {"model_change_notice", "incident_notification"}),
    ("Fixture C", 470000, 2, {"model_change_notice", "data_deletion", "artifact_attestation", "incident_notification"}),
)
CAPABILITIES = (
    # ID, maturity, target, modeled cost, risk addressed, dependencies
    ("evidence", 2, 4, 180000, 8, ()),
    ("identity", 1, 4, 260000, 14, ("evidence",)),
    ("data", 2, 4, 240000, 11, ("evidence",)),
    ("runtime", 2, 4, 220000, 10, ("identity",)),
    ("continuity", 1, 3, 140000, 6, ()),
)


def vendor_review(trust):
    rows = []
    for name, annual, risk, submitted in SUPPLIERS:
        missing = sorted(set(REQUIRED) - submitted)
        rows.append({"vendor": name, "annual_modeled_usd": annual, "risk_score": risk,
                     "missing_evidence": missing, "eligible_for_review": not missing and risk <= 3})
    eligible = [row for row in rows if row["eligible_for_review"]]
    preferred = min(eligible, key=lambda row: (row["annual_modeled_usd"], row["risk_score"]))
    safer = min(eligible, key=lambda row: (row["risk_score"], row["annual_modeled_usd"]))
    return {
        "scope": "fictional procurement scorecard; no supplier acceptance",
        "contract_security_schedule": REQUIRED, "supplier_scores": rows,
        "preferred_for_review": preferred["vendor"], "lower_risk_alternative": safer["vendor"],
        "lower_risk_annual_premium_usd": safer["annual_modeled_usd"] - preferred["annual_modeled_usd"],
        "precedent": trust["vendor_review"]["decision"],
        "review_stages": ["Validate submitted evidence and supplier scope",
                          "Exercise identity, logging, and revocation in an isolated integration",
                          "Obtain procurement and security disposition",
                          "Track annual reassessment, model changes, and exit/deletion"],
        "release_owner": "Fixture procurement and security reviewers", "decision": "held for acceptance",
    }


def allocation(budget):
    feasible = []
    for count in range(len(CAPABILITIES) + 1):
        for option in combinations(CAPABILITIES, count):
            ids = {row[0] for row in option}
            cost = sum(row[3] for row in option)
            if cost <= budget and all(set(row[5]) <= ids for row in option):
                feasible.append({"capabilities": sorted(ids), "cost_usd": cost,
                                 "risk_points_addressed": sum(row[4] for row in option)})
    return max(feasible, key=lambda row: (row["risk_points_addressed"], -row["cost_usd"], row["capabilities"]))


def investment(transformation):
    return {
        "scope": "fictional investment planning with ordinal risk points",
        "maturity_rubric": ["1 ad hoc", "2 repeatable", "3 defined", "4 measured", "5 optimized"],
        "assessment": [{"capability": key, "baseline": before, "target": target, "estimated_usd": cost,
                        "priority_points": score, "dependencies": deps}
                       for key, before, target, cost, score, deps in CAPABILITIES],
        "scenarios": [{"budget_usd": budget, **allocation(budget)} for budget in (470000, 680000, 900000)],
        "change_execution": transformation["change_plan"],
        "financial_evidence": {"roi_scenarios": len(transformation["options"]),
                               "realized_usd": transformation["realized_cash_savings"]},
        "decision": "Fund the evidence foundation and pursue a limited risk-scoped pilot after gate review",
        "approval": "Executive sponsor and finance disposition pending",
    }
