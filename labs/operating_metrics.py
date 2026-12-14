"""Measure the fixture SOC and reconcile the existing practice and transformation models."""
from collections import Counter
from statistics import mean
from time import perf_counter_ns

from app.workflow import digest


def soc(module, operator=None):
    if not callable(operator) and operator is not None:
        raise TypeError("Operator must be callable")
    rows = []
    used = set()
    counts = Counter()
    bucket = {(True, True): "tp", (True, False): "fp", (False, True): "fn", (False, False): "tn"}
    for event in module.fixtures():
        started = perf_counter_ns()
        case = module.triage(event)
        detected = perf_counter_ns()
        alert, truth = case["alert"], event["ground_truth"]
        counts[bucket[alert, truth]] += 1
        row = {"id": event["event_id"], "alert": alert, "ground_truth": truth}
        if alert:
            proposal = {"case_id": row["id"], "action": "simulate_containment"}
            checksum = digest(proposal)
            before = module.respond(case, used_tokens=used)
            if before.get("simulated_containment") or before["executed"]:
                raise ValueError("Response proceeded without approval")
            review_start = perf_counter_ns()
            approved = True if operator is None else operator(proposal, checksum) is True
            review_end = perf_counter_ns()
            response = module.respond(case, {**proposal, "reviewer": "local fixture reviewer",
                                            "token": checksum, "approved": approved}, used)
            recovered = perf_counter_ns()
            contained = response.get("simulated_containment", False)
            replay = module.respond(case, {**proposal, "reviewer": "local fixture reviewer",
                                          "token": checksum, "approved": approved}, used)
            if contained != approved or response["executed"] or replay.get("simulated_containment") or replay["executed"]:
                raise ValueError("Approval enforcement or replay check failed")
            row.update({"ingest_to_detect_us": (detected - started) / 1000,
                        "review_elapsed_us": (review_end - review_start) / 1000,
                        "detect_to_validated_response_us": (recovered - detected) / 1000 if contained else None,
                        "approval_sha256": checksum, "decision": "approve" if approved else "deny",
                        "simulated_response": contained, "replay_blocked": approved})
        rows.append(row)

    tp = [row for row in rows if row["alert"] and row["ground_truth"]]
    recovered = [row for row in tp if row["simulated_response"]]
    negatives = counts["fp"] + counts["tn"]
    return {"scope": "observed local injected-event playback; no real response actions",
            "review_source": "local operator" if operator else "scripted fixture",
            "events": len(rows), "confusion_matrix": {k: counts[k] for k in ("tp", "fp", "tn", "fn")},
            "false_positive_rate": counts["fp"] / negatives if negatives else None,
            "mttd_us": mean(r["ingest_to_detect_us"] for r in tp) if tp else None,
            "mttd_samples": len(tp),
            "mttr_us": mean(r["detect_to_validated_response_us"] for r in recovered) if recovered else None,
            "mttr_samples": len(recovered),
            "operator_elapsed_seconds": sum(r.get("review_elapsed_us", 0) for r in rows) / 1e6 if operator else None,
            "operator_elapsed_definition": "local review wall time, including time at the prompt",
            "rows": rows}


def allocate(contracts, headcount):
    """Maximize priority-weighted staffed capacity with integer min/max staffing."""
    plan = []
    for row in contracts:
        baseline = row["planned_fte"]
        if type(baseline) is not int or baseline < 1:
            raise ValueError("A contract needs a positive baseline FTE plan")
        misses_target = row["delivery"]["contractor_performance"] == "review"
        months = row["recompete"]["months_until_expiry"]
        priority = 1 + 2 * misses_target + (months <= 12)
        minimum, maximum = max(1, baseline - 3), baseline + 3
        plan.append({"contract": row["id"], "baseline": baseline, "minimum": minimum,
                     "maximum": maximum, "priority": priority, "recommended": minimum})
    left = headcount - sum(row["minimum"] for row in plan)
    if left < 0 or headcount > sum(row["maximum"] for row in plan):
        raise ValueError("Staffing capacity lies outside feasible contract limits")
    for row in sorted(plan, key=lambda item: (-item["priority"], item["contract"])):
        extra = min(left, row["maximum"] - row["minimum"])
        row["recommended"] += extra
        left -= extra
    return {"fte": headcount, "rows": plan,
            "objective": "maximize FTE points weighted by SLA remediation and near-term recompetes",
            "priority_points": sum(row["priority"] * row["recommended"] for row in plan),
            "baseline_priority_points": sum(row["priority"] * row["baseline"] for row in plan)}


def practice(report):
    base = report["baseline"]
    rows = base["contracts"]
    fields = {"annual_revenue_usd": "revenue_usd", "direct_cost_usd": "direct_cost_usd",
              "indirect_cost_usd": "indirect_cost_usd", "contribution_usd": "contribution_usd"}
    reconciliation = {total: base[total] - sum(row[contract] for row in rows)
                      for total, contract in fields.items()}
    net = base["annual_revenue_usd"] - base["direct_cost_usd"] - base["indirect_cost_usd"]
    if (any(reconciliation.values()) or net != base["contribution_usd"]
            or base["fte"] != sum(row["planned_fte"] for row in rows)):
        raise ValueError("Practice totals do not reconcile")
    sensitivity = {}
    for label, adjustment in (("downside", -.15), ("base", 0), ("upside", .15)):
        sensitivity[label] = round(sum(row["revenue_usd"] * max(0, min(1,
            row["recompete"]["win_probability_assumption"] + adjustment)) for row in rows))
    return {"scope": report["scope"], "source_sha256": digest(report),
            "annual_revenue_usd": base["annual_revenue_usd"], "contribution_usd": net,
            "reconciliation_variance_usd": reconciliation,
            "staffing": allocate(rows, base["fte"]), "staffing_minus_six_fte": allocate(rows, base["fte"] - 6),
            "capture_pipeline": report["capture_pipeline"],
            "weighted_renewal_revenue_sensitivity_usd": sensitivity,
            "renewal_assumption": "Win probabilities vary by 15 percentage points; modeled annual contract value",
            "annual_contribution_sensitivity": report["forecast_sensitivity"],
            "signoffs": report["signoffs"]}


def adoption(executive, transformation):
    baseline = executive["transformation"]
    options = []
    for row in transformation["options"]:
        annual_budget = row["annual_operating_usd"] + row["one_time_transition_usd"]
        net = row["annual_net_cash_assumption_usd"] - row["one_time_transition_usd"]
        options.append({**row, "first_year_net_cash_scenario_usd": round(net, 2),
                        "first_year_cash_roi_fraction": round(net / annual_budget, 4)})
    return {"measured_machine_runtime": executive["productivity_lab"],
            "synthetic_business_scenarios": options,
            "synthetic_adoption": transformation["synthetic_cohort"],
            "synthetic_readiness": {"maturity": baseline["maturity"],
                                    "maturity_scale": baseline["maturity_levels"],
                                    "training": baseline["training"],
                                    "enablement_plan": baseline["enablement_plan"]},
            "decision": transformation["recommendation"], "change_plan": transformation["change_plan"],
            "realized_cash_savings_usd": None, "business_signoff": "pending",
            "sources": {"executive_sha256": digest(executive), "transformation_sha256": digest(transformation)}}
