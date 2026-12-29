"""Contractor-side practice planning over the existing fictional service model."""
from labs.practice_operations import operating_review
from tower.practice_simulation import model

SCALE = 3
CAPTURE = ((6_500_000, .45), (12_000_000, .35), (5_000_000, .6))
OWNERS = ("CDM Director", "SOC Director", "Endpoint Director", "Zero Trust Director", "Cloud Director")


def portfolio(scenario=None):
    source = model(**(scenario or {}))
    contracts = []
    for index, service in enumerate(source["services"]):
        # CDM and SOC each have a lead and a smaller follow-on contract.
        portions = (60, 40) if index < 2 else (100,)
        for order, percent in enumerate(portions):
            rev = round(service["revenue"] * SCALE * percent / 100)
            direct = round(service["direct_cost"] * SCALE * percent / 100)
            overhead = round(service["indirect_cost"] * SCALE * percent / 100)
            target = .97
            observed = service["sla_attainment"]
            contracts.append({
                "id": f"FED-{index + 1}-{order + 1}", "service": service["service"], "owner": OWNERS[index],
                "contract_type_assumption": "time and materials" if index >= 3 else "firm fixed price",
                "revenue_usd": rev, "direct_cost_usd": direct, "indirect_cost_usd": overhead,
                "contribution_usd": rev - direct - overhead,
                "delivery": {"sla_observations": 100, "sla_met": round(observed * 100),
                             "sla_target": target,
                             "contractor_performance": "review" if observed < target else "on target",
                             "action": "Review cause and corrective-action evidence with delivery lead"
                                       if observed < target else "Continue monthly sampling"},
                "recompete": {"months_until_expiry": 8 + index * 2 + order, "win_probability_assumption":
                              service["renewal_probability"], "owner": "Capture Lead",
                              "gate": "Review past performance, staffing continuity and pricing before bid"},
            })
    def total(key):
        return sum(row[key] for row in contracts)

    staffing = {name: {"fte": row["fte"] * SCALE, "loaded_rate_usd": row["assumed_loaded_cost"]}
                for name, row in source["staffing"].items()}
    fte = sum(row["fte"] for row in staffing.values())
    revenue = total("revenue_usd")
    previous = 0
    cumulative = 0
    for contract in contracts:
        cumulative += contract["revenue_usd"]
        allocated = fte * cumulative // revenue
        contract["planned_fte"] = allocated - previous
        previous = allocated
    labor = sum(row["fte"] * row["loaded_rate_usd"] for row in staffing.values())
    direct = total("direct_cost_usd")
    contribution = total("contribution_usd")
    return {
        "contracts": contracts, "annual_revenue_usd": revenue, "gross_profit_usd": revenue - direct,
        "direct_cost_usd": direct, "indirect_cost_usd": total("indirect_cost_usd"),
        "contribution_usd": contribution, "contribution_margin": round(contribution / revenue, 4),
        "staffing": staffing, "fte": fte,
        "loaded_labor_plan_reference_usd": labor,
        "loaded_labor_is_additional_expense": False,
        "weighted_utilization": source["weighted_utilization"],
        "revenue_at_recompete_risk_usd": source["renewal_at_risk"] * SCALE,
    }


def build():
    base = portfolio()
    return {
        "scope": "fictional federal contractor-side annual planning scenario",
        "assumptions": ["All financial, staffing and delivery inputs are hypothetical",
                        "Service direct-cost ratios already include labor; staffing is a capacity reference",
                        "Qualified capture pipeline and probability-weighted value are excluded from annual revenue"],
        "baseline": base,
        "operating_review": operating_review(base),
        "forecast_sensitivity": {
            label: {"contribution_usd": case["contribution_usd"],
                    "variance_usd": case["contribution_usd"] - base["contribution_usd"]}
            for label, case in (("rate compression", portfolio({"rate_delta": -.05})),
                                ("higher labor costs", portfolio({"labor_inflation": .1})),
                                ("utilization pressure", portfolio({"utilization_delta": -.05})))
        },
        "capture_pipeline": {"qualified_usd": sum(x[0] for x in CAPTURE),
                             "weighted_usd": int(sum(value * probability for value, probability in CAPTURE)),
                             "is_booked": False},
        "staffing_plan": ["Hold a shared incident surge pool within forecast capacity",
                          "Review clearance lead times and succession coverage before each recompete",
                          "Require a separately reviewed capacity forecast before committing new hires"],
        "signoffs": {role: "pending" for role in ("Finance", "Capture Lead", "Practice Owner")},
    }
