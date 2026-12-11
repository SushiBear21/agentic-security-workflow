"""Offline acquisition alternatives analysis over a fictional, grounded catalog."""
from itertools import combinations

from app.workflow import digest

REQUIREMENTS = (
    ("R-01", "endpoint coverage", "Endpoint team needs managed detection for eligible devices.", "endpoint"),
    ("R-02", "central logging", "SOC needs a shared audit export and retention.", "logging"),
    ("R-03", "identity controls", "Access owners need conditional access and entitlement review.", "identity"),
    ("R-04", "cloud posture", "Cloud owners need account inventory and configuration monitoring.", "posture"),
)
# Name, vehicle, capabilities, annual price per unit, units, transition cost, risk score.
OPTIONS = (
    ("Incumbent Endpoint", "Order renewal", ("endpoint", "logging"), 90, 12000, 65_000, 2),
    ("Incumbent Identity", "Order renewal", ("identity",), 52, 12000, 40_000, 2),
    ("Incumbent Cloud", "Order renewal", ("posture", "logging"), 63, 12000, 35_000, 3),
    ("Enterprise Bundle", "Competed task order", ("endpoint", "logging", "identity"), 92, 12000, 180_000, 3),
    ("Cloud Module", "Competed task order", ("posture",), 46, 12000, 90_000, 2),
    ("Low-price Suite", "Competed task order", ("endpoint", "logging", "identity", "posture"), 70, 12000, 50_000, 5),
)
YEARS = 3
MAX_VENDOR_RISK = 3


def cost(option):
    return option[3] * option[4] * YEARS + option[5]


def analyze_requirements(model_draft=None):
    if model_draft is not None:
        expected = {ident: capability for ident, _, _, capability in REQUIREMENTS}
        if not isinstance(model_draft, list) or len(model_draft) != len(expected):
            raise ValueError("Draft must cover the source requirement set")
        suggestions = {}
        for row in model_draft:
            if (not isinstance(row, dict) or set(row) != {"requirement", "capability"}
                    or not isinstance(row["requirement"], str)
                    or row["requirement"] in suggestions):
                raise ValueError("Invalid or duplicate draft requirement")
            suggestions[row["requirement"]] = row["capability"]
        if suggestions != expected:
            raise ValueError("Draft capability does not match the grounded requirement map")
    return [{"requirement": ident, "label": label, "source_excerpt": text,
             "capability": capability, "draft_source": "imported model draft" if model_draft is not None else "offline fixture",
             "review_status": "human review pending"}
            for ident, label, text, capability in REQUIREMENTS]


def evaluate(selection, required):
    coverage = {feature for row in selection for feature in row[2]}
    missing = sorted(required - coverage)
    vendors_above_limit = [row[0] for row in selection if row[-1] > MAX_VENDOR_RISK]
    overlap = sorted(feature for feature in coverage if sum(feature in r[2] for r in selection) > 1)
    return {"options": [row[0] for row in selection], "cost_usd": sum(map(cost, selection)),
            "coverage": sorted(coverage), "missing": missing, "duplicate_features": overlap,
            "above_risk_limit": vendors_above_limit, "eligible": not missing and not vendors_above_limit}


def recommend(model_draft=None):
    requirements = analyze_requirements(model_draft)
    required = {item['capability'] for item in requirements}
    baseline = evaluate(OPTIONS[:3], required)
    portfolios = [
        evaluate(group, required) for count in range(1, len(OPTIONS) + 1)
        for group in combinations(OPTIONS, count)
    ]
    ranked = sorted((row for row in portfolios if row["eligible"]),
                    key=lambda row: (row["cost_usd"], len(row["duplicate_features"]), row["options"]))
    selected = ranked[0]
    proposal = {
        "scope": "fictional acquisition recommendation",
        "requirements_draft": requirements,
        "analysis_method": "grounded model-draft import and deterministic ranking; no model calls" if model_draft is not None
        else "deterministic requirements tagging and grounded portfolio ranking; no model calls",
        "catalog": [{"option": name, "vehicle": vehicle, "capabilities": list(features),
                     "unit_price_annual_usd": rate, "license_units": seats,
                     "transition_cost_usd": transition, "risk": risk}
                    for name, vehicle, features, rate, seats, transition, risk in OPTIONS],
        "horizon_years": YEARS, "max_vendor_risk": MAX_VENDOR_RISK,
        "portfolios_evaluated": len(portfolios), "portfolios_eligible": len(ranked),
        "baseline": baseline, "recommendation": selected,
        "estimated_savings_usd": baseline["cost_usd"] - selected["cost_usd"],
        "excluded_low_price_example": evaluate(OPTIONS[-1:], required),
        "planning_gates": ["Validate demand and security requirements with owners",
                           "Reconcile contract scope, indirect costs, exit and interoperability",
                           "Have contracting and the COR review total cost and vendor risk",
                           "Record a separate decision before sharing a recommendation"],
        "cost_basis": "Three years of assumed licensing plus one-time transition; no discounting",
    }
    return {"proposal": proposal, "sha256": digest(proposal), "decision": "human review pending"}


def review(record, reviewer, confirmed_digest):
    actual = digest(record["proposal"])
    if reviewer != "fixture-reviewer" or confirmed_digest != actual or record["sha256"] != actual:
        raise ValueError("Separate review role and exact proposal digest required")
    return {"scope": "self-attested local review simulation", "proposal_sha256": actual,
            "decision": "accepted for simulation", "purchase_authorized": False}
