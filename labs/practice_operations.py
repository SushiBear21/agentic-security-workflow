"""Operating review over the fictional federal practice contracts."""

from math import ceil

QUARTERS = ("Q1", "Q2", "Q3", "Q4")
WORK_HOURS = 2080
UTILIZATION_TARGET = .80


def annual_plan(contracts):
    rows = []
    for contract in contracts:
        # Use integer dollars and put rounding in the last quarter.
        annual = contract["revenue_usd"]
        quarters = [annual // 4] * 3 + [annual - 3 * (annual // 4)]
        for index, plan in enumerate(quarters):
            # The exercise is at Q2 close. Two earned periods plus two forecast periods.
            booked = index < 2
            change = (-.02 if booked else -.04) if contract["id"] == "FED-1-1" else 0
            estimate = round(plan * (1 + change))
            rows.append({"contract": contract["id"], "quarter": QUARTERS[index],
                         "plan_usd": plan, "latest_estimate_usd": estimate,
                         "basis": "simulated actual" if booked else "forecast",
                         "variance_usd": estimate - plan})
    return {"rows": rows, "planned_usd": sum(row["plan_usd"] for row in rows),
            "forecast_usd": sum(row["latest_estimate_usd"] for row in rows),
            "variance_usd": sum(row["variance_usd"] for row in rows),
            "unawarded_capture_in_revenue": False}


def subcontract_review(contracts):
    rows = []
    for index, contract in enumerate(contracts):
        revenue = contract["revenue_usd"]
        direct = contract["direct_cost_usd"]
        overhead = contract["indirect_cost_usd"]
        # This is an allocation of existing direct cost.
        partner = round(direct * (.40 if index == 0 else .18))
        core = direct - partner
        downside = round(partner * 1.15)
        contribution = revenue - core - partner - overhead
        downside_contribution = revenue - core - downside - overhead
        rows.append({"contract": contract["id"], "revenue_usd": revenue, "prime_direct_usd": core,
                     "subcontract_cost_usd": partner, "indirect_usd": overhead,
                     "contribution_usd": contribution, "contribution_margin": round(contribution / revenue, 4),
                     "partner_rate_increase_assumption": .15,
                     "downside_contribution_usd": downside_contribution,
                     "downside_margin": round(downside_contribution / revenue, 4),
                     "action": "vendor recovery and pricing review" if downside_contribution / revenue < .15
                               else "monitor delivery and margin"})
    return {"rows": rows, "contribution_usd": sum(r["contribution_usd"] for r in rows),
            "downside_contribution_usd": sum(r["downside_contribution_usd"] for r in rows)}


def staffing(contracts):
    rows = []
    for index, contract in enumerate(contracts):
        fte = contract["planned_fte"]
        hours = fte * WORK_HOURS
        assigned = round(hours * (.76 if index == 0 else .82))
        required = ceil(fte * .30)
        currently_eligible = max(0, required - (2 if index == 0 else 0))
        pipeline = 2 if index == 0 else 0
        gap = required - currently_eligible
        rows.append({"contract": contract["id"], "fte": fte, "available_hours": hours,
                     "billable_hours": assigned, "utilization": round(assigned / hours, 4),
                     "utilization_target": UTILIZATION_TARGET, "required_eligible_fte": required,
                     "eligible_now_fte": currently_eligible, "pending_eligibility_fte": pipeline,
                     "unfilled_eligible_fte": gap, "eligibility_wait_days_assumed": 45 if pipeline else 0,
                     "decision": "hold restricted assignments and resequence eligible work" if gap else "review staffing"})
    available = sum(r["available_hours"] for r in rows)
    billable = sum(r["billable_hours"] for r in rows)
    return {"rows": rows, "fte": sum(r["fte"] for r in rows), "available_hours": available,
            "billable_hours": billable, "weighted_utilization": round(billable / available, 4),
            "eligible_staffing_gap": sum(r["unfilled_eligible_fte"] for r in rows)}


def adoption(contracts):
    rows = []
    for index, contract in enumerate(contracts):
        eligible = 200 + index * 40
        activated = round(eligible * (.50 if index == 0 else .80))
        repeat = round(activated * .75)
        checks = contract["delivery"]
        rows.append({"contract": contract["id"], "window": "simulated Q2", "eligible": eligible,
                     "activated": activated, "repeat_users": repeat, "activation_rate": activated / eligible,
                     "repeat_rate_among_activated": repeat / activated,
                     "sla_attainment": checks["sla_met"] / checks["sla_observations"],
                     "sla_target": checks["sla_target"],
                     "next_review": "remove onboarding blocker" if activated / eligible < .70
                                    else "validate delivery outcomes with customer"})
    return rows


def operating_review(baseline):
    contracts = baseline["contracts"]
    plan = annual_plan(contracts)
    subcontract = subcontract_review(contracts)
    capacity = staffing(contracts)
    if (plan["planned_usd"] != baseline["annual_revenue_usd"]
            or subcontract["contribution_usd"] != baseline["contribution_usd"]
            or capacity["fte"] != baseline["fte"]):
        raise ValueError("Operating review did not reconcile to the practice baseline")
    return {"scope": "fictional Q2 operating review", "annual_plan": plan,
            "subcontractor_profitability": subcontract, "staffing": capacity,
            "customer_delivery": adoption(contracts),
            "signoffs": {"finance": "pending", "delivery": "pending", "staffing_owner": "pending"}}
