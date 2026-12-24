"""Budget, acquisition, product and federal customer decision exercises."""

from itertools import combinations

from labs.enterprise_governance import annual_loss_comparison, product


def finance(rate=.10, ceiling=20_000_000):
    # Name, build cost, annual non-inference cost, annual requests, unit cost,
    # released hours, value per hour, and annual risk benefit weighted for confidence.
    options = (
        ("SOC copilots", 7_000_000, 900_000, 12_000_000, .014, 45_000, 105, 1_000_000, .65),
        ("Governed RAG", 8_000_000, 650_000, 8_000_000, .018, 34_000, 110, 800_000, .6),
        ("Identity workflow", 5_000_000, 375_000, 5_000_000, .008, 24_000, 100, 950_000, .8),
        ("Autonomous expansion", 12_000_000, 1_100_000, 20_000_000, .028, 36_000, 105, 600_000, .4),
    )
    if rate < 0 or ceiling <= 0:
        raise ValueError("Invalid portfolio assumptions")
    rows = []
    for name, build, run, requests, unit, hours, hourly, loss, confidence in options:
        inference = requests * unit
        net = hours * hourly + loss * confidence - run - inference
        cost = build + 3 * (run + inference)
        rows.append({"name": name, "upfront_usd": build, "annual_inference_usd": round(inference),
                     "three_year_tco_usd": round(cost), "annual_productivity_hours": hours,
                     "annual_risk_adjusted_benefit_usd": round(loss * confidence),
                     "roi": round((3 * net - build) / cost, 4),
                     "npv_usd": round(-build + sum(net / (1 + rate) ** year for year in range(1, 4))),
                     "doubled_inference_npv_usd": round(-build + sum(
                         (net - inference) / (1 + rate) ** year for year in range(1, 4)))})
    feasible = [choice for count in range(len(rows) + 1) for choice in combinations(rows, count)
                if sum(r["upfront_usd"] for r in choice) <= ceiling]
    selected = max(feasible, key=lambda group: sum(r["npv_usd"] for r in group))
    return {"scope": "synthetic capital allocation; assumes independent benefits and constant annual usage",
            "discount_rate": rate, "capital_ceiling_usd": ceiling, "options": rows,
            "selected": [r["name"] for r in selected],
            "selected_upfront_usd": sum(r["upfront_usd"] for r in selected),
            "portfolio_npv_usd": sum(r["npv_usd"] for r in selected)}


def transformation(investment):
    lanes = [
        ("AI pilots", 20_000_000, "CISO", 2027, "RAG retrieval and bounded agent actions"),
        ("Identity and Zero Trust", 10_000_000, "Architecture", 2028, "Scoped identity and exposure review"),
        ("Data, graph and observability", 8_000_000, "Platform", 2027, "Connect ownership, retrieval evidence and release telemetry"),
        ("Security operations and recovery", 7_000_000, "SOC", 2028, "Correlate incident triage and recovery evidence"),
        ("Workforce and change", 5_000_000, "Transformation", 2029, "Role-based training and adoption checkpoints"),
    ]
    return {"scope": "fictional modernization program; no authorized spending",
            "total_budget_usd": sum(row[1] for row in lanes),
            "roadmap": [{"lane": a, "usd": b, "owner": c, "wave": d, "gate": e} for a, b, c, d, e in lanes],
            "investment_candidates": investment["selected"],
            "tracking": [{"metric": "median triage minutes", "baseline_assumed": 45, "target": 25},
                         {"metric": "eligible responders trained", "baseline_assumed": .22, "target": .85},
                         {"metric": "AI decisions producing review telemetry", "baseline_assumed": .10, "target": .95}],
            "telemetry_contract": ["trace_id", "retrieval_sources", "model_version", "policy_decision",
                                   "approval_receipt", "latency_ms", "cost_usd", "outcome"],
            "measured_live_outcomes": None}


def acquisitions():
    targets = (("Aster", "higher", .05, .03, 290000, 3, 2),
               ("Birch", "mid", .10, .05, 480000, 5, 3),
               ("Cedar", "lower", .17, .07, 770000, 7, 4))
    rows = []
    for index, (name, maturity, before, after, cap, tools, future) in enumerate(targets):
        inherent, projected = annual_loss_comparison(before, after, (25000, 110000, cap), seed=20270000 + index)
        rows.append({"target": name, "maturity": maturity, "inherited_loss": inherent,
                     "target_residual_loss": projected, "tools_current": tools, "tools_target": future,
                     "annual_license_avoidance_usd": (tools - future) * 28000,
                     "decision": "hold integration until inheritance is verified" if maturity == "lower" else "conditional review",
                     "diligence_requests": ["privileged account inventory", "incident history", "vendor and license inventory",
                                            "restore receipts"],
                     "plan": [{"day": 30, "owner": "Integration Security", "gate": "Inventory and restrict sensitive access"},
                              {"day": 60, "owner": "Architecture", "gate": "Map inherited controls and consolidate approved tools"},
                              {"day": 100, "owner": "Risk", "gate": "Retest and dispose of open exceptions"}]})
    return {"scope": "three fictional acquisitions", "targets": rows,
            "control_harmonization": ["identity and MFA", "vendor review", "incident reporting", "recovery testing"],
            "finance_and_legal_review": "pending"}


def customers():
    rows = []
    for name, eligible, active, availability, blocker, renewal in (
        ("Civilian A", 1200, 960, .99, None, 2_400_000),
        ("Civilian B", 800, 360, .96, "network approval", 1_600_000),
        ("Defense C", 550, 495, .995, None, 1_900_000),
    ):
        adoption = active / eligible
        score = round(100 * (.55 * adoption + .30 * availability + .15 * (blocker is None)))
        rows.append({"customer": name, "eligible": eligible, "active": active, "adoption": adoption,
                     "availability": availability, "health": score, "blocker": blocker,
                     "renewal_value_usd": renewal, "estimated_renewal_probability": score / 100,
                     "weighted_renewal_usd": round(renewal * score / 100),
                     "executive_review": {"owner": "Federal Delivery", "decision": "clear deployment dependency" if blocker
                                          else "validate expansion with mission owner",
                                          "mission_evidence": "Compare monitored workflow coverage to agreed baseline"}})
    return {"scope": "fictional federal portfolio; health score is a scenario input to forecast",
            "accounts": rows, "weighted_renewal_usd": sum(r["weighted_renewal_usd"] for r in rows)}


def product_strategy():
    return {**product(), "target_market": "regulated enterprises with tool-using AI workflows",
            "alternatives": ["manual assurance review", "integrated AI platform controls", "specialized gateway"],
            "positioning_hypothesis": "Independent execution evidence reduces time to approve controlled AI actions",
            "discovery_plan": ["Validate buyer and workflow", "Test willingness to pay", "Assess renewal drivers"],
            "release_gates": ["rollback drill", "source lineage", "tenant isolation", "customer acceptance"],
            "market_and_adoption_evidence": "pending customer discovery"}


def capture():
    notices = [
        {"title": "DHS NOSC Network, Cloud, and Cyber Services 2.0", "notice": "70RTAC26R00000007",
         "url": "https://sam.gov/workspace/contract/opp/2fc4214fd3754106ac745bf93a29369e/view"},
        {"title": "C4 Cyber Security Support Services", "notice": "public SAM solicitation",
         "url": "https://sam.gov/workspace/contract/opp/b509dc15779446498afc9391c967cd6e/view"},
    ]
    rows = []
    for name, fte, rate, other, price, confidence, key_staff in (
        ("aligned defensive services", 24, 165000, 800000, 5_600_000, .35, True),
        ("unfilled specialist team", 30, 185000, 900000, 6_850_000, .22, False),
    ):
        cost = fte * rate + other
        margin = (price - cost) / price
        rows.append({"scenario": name, "fte": fte, "loaded_rate_usd": rate, "other_cost_usd": other,
                     "price_usd": price, "total_cost_usd": cost, "margin": round(margin, 4),
                     "modeled_probability": confidence, "weighted_contribution_usd": round((price - cost) * confidence),
                     "key_staff_confirmed": key_staff,
                     "decision": "bid for internal review" if key_staff and margin >= .12 else "no bid"})
    return {"scope": "public solicitation references; all proposal requirements, labor and pricing below are synthetic",
            "references": notices, "bid_models": rows,
            "compliance_matrix": [{"section": "technical", "deliverable": "service approach", "owner": "Solution",
                                   "status": "reconcile to final solicitation and amendments"},
                                  {"section": "staffing", "deliverable": "staffing and availability", "owner": "Delivery",
                                   "status": "validate before proposal release"},
                                  {"section": "price", "deliverable": "cost reconciliation", "owner": "Finance",
                                   "status": "pending independent review"}],
            "competitive_analysis": {"simulated_alternatives": ["incumbent integrator", "specialist teaming partner"],
                                     "strategy": "Differentiate with measurable handoff and deployment evidence"},
            "submission_authorized": False}
