"""Offline, fictional federal cybersecurity services practice model. No actual P&L."""
import argparse
import hashlib
import json
from pathlib import Path

SERVICES = (
    ("CDM", 7_200_000, 0.69, 0.78, 0.96, 0.93),
    ("SOC/MDR", 6_800_000, 0.73, 0.81, 0.98, 0.91),
    ("EDR/XDR", 4_900_000, 0.65, 0.76, 0.97, 0.94),
    ("Zero Trust", 4_400_000, 0.67, 0.79, 0.95, 0.90),
    ("Cloud Security", 4_100_000, 0.64, 0.82, 0.97, 0.92),
)
# Rates and allocations are assumptions, not observed contracts.
ROLES = {"analyst": (42, 155000), "engineer": (34, 195000), "architect": (15, 245000), "delivery": (9, 225000)}
ACTIONS = {"approve_reallocation", "approve_capture_investment"}

def model(rate_delta=0.0, utilization_delta=0.0, labor_inflation=0.0, renewal_delta=0.0):
    if not -0.5 <= rate_delta <= 0.5 or not -0.5 <= utilization_delta <= 0.5:
        raise ValueError("scenario outside bounded range")
    if not -0.5 <= labor_inflation <= 0.5 or not -0.5 <= renewal_delta <= 0.5:
        raise ValueError("scenario outside bounded range")
    rows = []
    for name, revenue, direct_ratio, utilization, sla, renewal in SERVICES:
        adjusted_util = min(1.0, max(0.0, utilization + utilization_delta))
        adjusted_revenue = revenue * (1 + rate_delta) * adjusted_util / utilization
        direct = revenue * direct_ratio * (1 + labor_inflation)
        indirect = adjusted_revenue * 0.12
        rows.append({"service": name, "revenue": round(adjusted_revenue, 2),
                     "direct_cost": round(direct, 2), "indirect_cost": round(indirect, 2),
                     "gross_margin": round((adjusted_revenue-direct)/adjusted_revenue, 4),
                     "contribution_margin": round((adjusted_revenue-direct-indirect)/adjusted_revenue, 4),
                     "utilization": round(adjusted_util, 3), "sla_attainment": sla,
                     "renewal_probability": round(min(1, max(0, renewal+renewal_delta)), 3)})
    revenue = sum(r["revenue"] for r in rows)
    direct = sum(r["direct_cost"] for r in rows)
    indirect = sum(r["indirect_cost"] for r in rows)
    return {"synthetic": True, "services": rows, "annual_revenue": round(revenue, 2),
            "direct_cost": round(direct, 2), "indirect_cost": round(indirect, 2),
            "gross_margin": round((revenue-direct)/revenue, 4),
            "contribution_margin": round((revenue-direct-indirect)/revenue, 4),
            "staffing": {k: {"fte": fte, "assumed_loaded_cost": cost} for k, (fte,cost) in ROLES.items()},
            "total_fte": sum(v[0] for v in ROLES.values()),
            "weighted_utilization": round(sum(r["utilization"]*r["revenue"] for r in rows)/revenue, 4),
            "renewal_at_risk": round(sum(r["revenue"]*(1-r["renewal_probability"]) for r in rows), 2),
            "pipeline": {"qualified": 14_000_000, "weighted": 5_900_000,
                         "capture_probability_assumption": 0.4214, "not_booked": True},
            "kpis": {"sla_attainment_weighted": round(sum(r["sla_attainment"]*r["revenue"] for r in rows)/revenue, 4),
                     "backlog_cases": 38, "mean_remediation_days_assumed": 12}}
def decision(action, approval=None):
    if action not in ACTIONS:
        raise ValueError("unsupported action")
    if not isinstance(approval, dict) or approval.get("action") != action or approval.get("approved") is not True or not approval.get("reviewer"):
        return {"executed": False, "reason": "explicit matching human approval required"}
    return {"executed": False, "approved_for_simulation": True, "reason": "no live financial or resource changes"}

def evidence():
    baseline = model()
    scenarios = {
        "rate_minus_5pct": model(rate_delta=-0.05),
        "utilization_minus_5points": model(utilization_delta=-0.05),
        "labor_plus_10pct": model(labor_inflation=0.10),
        "renewal_minus_10points": model(renewal_delta=-0.10),
    }
    result = {"label": "SYNTHETIC / NOT COMMERCIAL RESULTS", "baseline": baseline,
              "scenarios": {k: {"revenue":v["annual_revenue"],"gross_margin":v["gross_margin"],
                               "renewal_at_risk":v["renewal_at_risk"]} for k,v in scenarios.items()},
              "decision_example": decision("approve_reallocation"),
              "independent_signoff": "PENDING"}
    canonical = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    result["sha256"] = hashlib.sha256(canonical).hexdigest()
    return result

if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--output", default="practice-evidence.json")
    args=parser.parse_args()
    Path(args.output).write_text(json.dumps(evidence(), indent=2, sort_keys=True)+"\n")
