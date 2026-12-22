"""Rehearse risk ownership, challenge, independent assurance and executive decisions."""

from datetime import date
from html import escape

from app.workflow import digest
from labs.enterprise_governance import annual_loss_comparison

AS_OF = date(2026, 12, 22)
ROLES = {
    "engineering-owner": "first",
    "security-risk": "second",
    "internal-audit": "third",
    "risk-committee": "governing body",
}

# ID, scenario, monthly loss-event probabilities, severity (low/mode/high),
# annual expected loss tolerance, design requirement, accountable remediation action.
SCENARIOS = (
    ("AI", "Unapproved model output drives a downstream action", .13, .06,
     (20000, 120000, 600000), 200000, "independent-approval", "Extend the approval evidence to a hosted-model pilot"),
    ("IDENTITY", "Revoked privileges remain usable", .09, .02,
     (15000, 80000, 400000), 60000, "revocation-retest", "Prove revocation against the external identity provider"),
    ("SUPPLY", "An unverified artifact reaches deployment", .07, .02,
     (30000, 160000, 650000), 100000, "trusted-release-signer", "Establish trusted signer custody and repeat artifact verification"),
    ("RESILIENCE", "A service outage exceeds the recovery tolerance", .12, .04,
     (25000, 140000, 500000), 100000, "witnessed-restore", "Reperform recovery with an independent observer"),
)


def authorize(roles, assignments):
    expected = {"owner": "first", "challenger": "second", "assurer": "third", "acceptor": "governing body"}
    if (assignments.keys() != expected.keys() or len(set(assignments.values())) != len(expected)
            or any(roles.get(assignments[task]) != line for task, line in expected.items())):
        raise ValueError("Incompatible risk governance assignments")


def challenge(design, criterion, reviewer):
    passed = criterion in design["controls"]
    return {"reviewer": reviewer, "design_sha256": digest(design), "criterion": criterion,
            "outcome": "supported" if passed else "return for redesign",
            "finding": None if passed else f"Design omits {criterion}"}


def validate_treatment(design, decision, receipt, reviewer):
    exact = digest(design) == decision["design_sha256"] == receipt["design_sha256"]
    witnessed = receipt["witnessed_check"] == decision["criterion"] and receipt["observed"] is True
    return {"reviewer": reviewer, "receipt_sha256": digest(receipt),
            "design_sha256": receipt["design_sha256"],
            "outcome": "pass" if exact and witnessed and decision["outcome"] == "supported" else "insufficient",
            "scope": "simulated independent re-performance"}


def disposition(*, cutoff, tolerance, inherent, target, validation, exception):
    validated = validation["outcome"] == "pass"
    residual = target if validated else None
    if residual and residual["expected_usd"] <= tolerance:
        state = "within modeled appetite"
    elif exception and exception["expires"] <= cutoff:
        state = "expired exception; escalate"
    elif exception and validated:
        state = "time-limited exception"
    else:
        state = "hold for validation" if not validated else "escalate above appetite"
    return {"state": state, "validated_residual": residual,
            "decision_basis_expected_usd": (residual or inherent)["expected_usd"]}


def review(as_of=AS_OF):
    assignments = {"owner": "engineering-owner", "challenger": "security-risk",
                   "assurer": "internal-audit", "acceptor": "risk-committee"}
    authorize(ROLES, assignments)
    rows = []
    for index, (ident, scenario, before, after, magnitude, tolerance, criterion, action) in enumerate(SCENARIOS):
        design = {"id": ident, "controls": ["owner-monitoring"]}
        first = challenge(design, criterion, assignments["challenger"])
        revised = {"id": ident, "controls": ["owner-monitoring", criterion]}
        followup = challenge(revised, criterion, assignments["challenger"])
        inherent, target = annual_loss_comparison(before, after, magnitude, seed=20261220 + index)
        # Third line samples a separate fixture receipt. It neither remediates nor accepts the risk.
        receipt = {"design_sha256": digest(revised), "witnessed_check": criterion,
                   "observed": ident != "SUPPLY"}
        validation = validate_treatment(revised, followup, receipt, assignments["assurer"])
        exception = None
        if ident == "RESILIENCE":
            exception = {"id": "EX-001", "owner": assignments["owner"], "approved_by": assignments["acceptor"],
                         "expires": date(2026, 12, 21), "reason": "Temporary rehearsal recovery deviation",
                         "compensating_control": "Daily backup verification and escalation"}
        result = disposition(cutoff=as_of, tolerance=tolerance, inherent=inherent, target=target,
                             validation=validation, exception=exception)
        if exception:
            exception = {**exception, "expires": exception["expires"].isoformat(),
                         "approval_scope": "fictional; no external authority"}
        rows.append({"risk_id": ident, "scenario": scenario, "responsibilities": assignments,
                     "challenge": [first, followup], "proposed_design": revised,
                     "assurance": validation, "sample_receipt": receipt, "inherent": inherent, "target_residual": target,
                     "assumptions": {"monthly_event_probability": [before, after], "severity_usd": list(magnitude),
                                     "trials": 5000, "seed": 20261220 + index},
                     "appetite_expected_annual_usd": tolerance, "exception": exception, **result,
                     "remediation": {"owner": assignments["owner"], "action": action,
                                     "due": "2027-01-15", "state": "open",
                                     "closure_requirement": "Independent evidence and governing decision where required"}})
    return {"as_of": as_of.isoformat(), "roles": ROLES, "scope": "synthetic FAIR-informed governance exercise",
            "risks": rows, "summary": {"risks_reviewed": len(rows),
                                      "designs_returned": sum(r["challenge"][0]["outcome"] == "return for redesign" for r in rows),
                                      "unvalidated_treatments": sum(r["validated_residual"] is None for r in rows),
                                      "expired_exceptions": sum(r["state"].startswith("expired") for r in rows),
                                      "open_remediations": sum(r["remediation"]["state"] == "open" for r in rows)},
            "independent_operating_assurance": "pending"}


def dashboard(packet):
    rows = []
    for row in packet["risks"]:
        residual = row["validated_residual"]
        numbers = (f"${row['inherent']['expected_usd']:,}", f"${row['target_residual']['expected_usd']:,}",
                   f"${residual['expected_usd']:,}" if residual else "Pending validation")
        values = (row["risk_id"], *numbers, row["state"], row["remediation"]["action"], row["remediation"]["due"])
        rows.append("<tr>" + "".join(f"<td>{escape(value)}</td>" for value in values) + "</tr>")
    headings = ("Risk", "Inherent annual loss", "Target annual loss", "Validated fixture residual",
                "Decision", "Open remediation", "Due")
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><title>Executive risk review</title>"
            "<style>body{font:16px system-ui;max-width:75rem;margin:2rem auto;padding:0 1rem}"
            "th,td{padding:.65rem;text-align:left;border-bottom:1px solid #ccd3db}"
            "table{border-collapse:collapse}thead{background:#edf1f4}</style>"
            "<h1>Executive risk review</h1><p>Synthetic annual expected loss in USD. "
            "Open the JSON evidence for P90 and line-specific dispositions.</p><table>"
            "<thead><tr>" + "".join(f"<th scope='col'>{h}</th>" for h in headings) +
            "</tr></thead><tbody>" + "".join(rows) +
            "</tbody></table><p><a href='three-lines-risk.json'>Risk and remediation evidence</a></p></html>\n")
