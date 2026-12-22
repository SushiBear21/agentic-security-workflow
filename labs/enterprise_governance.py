"""Governance and management exercises with explicit decision inputs."""
from collections import Counter
from math import ceil
from random import Random
from statistics import fmean

from app.workflow import digest

STAGES = {
    "research": (),
    "model_eval": ("research",),
    "privacy_review": ("research",),
    "staging": ("model_eval", "privacy_review"),
    "release": ("staging",),
}


def delivery(receipts):
    passed = set()
    output = []
    for stage, dependencies in STAGES.items():
        record = receipts.get(stage)
        valid = (record is not None and record["decision"] == "pass"
                 and record["stage"] == stage and isinstance(record["evidence_sha256"], str)
                 and len(record["evidence_sha256"]) == 64 and all(dep in passed for dep in dependencies))
        if valid:
            passed.add(stage)
        output.append({"stage": stage, "state": "accepted in fixture" if valid else "hold",
                       "blocked_by": sorted(set(dependencies) - passed), "evidence": record})
    return {"stages": output, "release_authorized": "release" in passed}


def delivery_lab(benchmark, dataset):
    records = {"research": benchmark, "model_eval": dataset, "privacy_review": {"decision": "fixture-approved"},
               "staging": {"environment": "ephemeral", "test": "dry-run"}}
    receipts = {stage: {"stage": stage, "decision": "pass", "evidence_sha256": digest(value)}
                for stage, value in records.items()}
    packet = delivery(receipts)
    if packet["release_authorized"] or packet["stages"][-2]["state"] != "accepted in fixture":
        raise ValueError("Delivery stage gate failed")
    blocked = delivery({k: v for k, v in receipts.items() if k != "privacy_review"})
    if blocked["stages"][-2]["state"] != "hold":
        raise ValueError("Staging was accepted without privacy evidence")
    return {**packet, "missing_privacy_rehearsal": blocked["stages"][-2],
            "decision_for_owner": "retain evidence and seek a release review",
            "source": "offline engineering program fixture"}


def architecture(now=21):
    design = {"inventory_sha256": digest({"services": ["private gateway", "catalog"]}),
              "private_ingress": True, "privileged_actions_approved": True, "retention_days": 60}
    exception = {"id": "ARCH-01", "condition": "retention above 30 days", "expires_day": 21,
                 "owner": "Data Governance", "approved_by": "fixture risk reviewer"}
    active = now < exception["expires_day"]
    gates = {"private_ingress": design["private_ingress"],
             "privileged_actions": design["privileged_actions_approved"],
             "retention": design["retention_days"] <= 30 or active}
    return {"adr": {"id": "ADR-001", "decision": "Private gateway with scoped access and 30-day retention target",
                    "alternatives": ["Public ingress", "Single shared role"],
                    "reason": "Maintain private access and assign actions to scoped roles"},
            "design_sha256": digest(design), "gates": gates, "decision": "review" if all(gates.values()) else "hold",
            "exception": {**exception, "active": active, "design_sha256": digest(design)}}


def regulatory():
    scenarios = [
        {"id": "R-1", "jurisdiction": "EU", "use_case": "worker selection support", "impact": "employment",
         "assessment": "screen for Annex III and Article 6 applicability",
         "owner": "EU counsel", "status": "classification review"},
        {"id": "R-2", "jurisdiction": "US federal", "use_case": "internal document retrieval", "impact": "staff support",
         "assessment": "identify agency policy, data boundary and applicable federal requirements",
         "owner": "agency policy and privacy", "status": "applicability review"},
    ]
    return {"sources": ["https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
                        "https://www.nist.gov/itl/ai-risk-management-framework"],
            "cases": scenarios, "evidence": ["purpose", "affected groups", "data lineage", "oversight", "monitoring"],
            "gate": "hold deployment pending recorded counsel and impact assessment",
            "scope": "fictional triage; counsel determines applicability"}


def management_system():
    controls = [
        {"id": "IMS-01", "theme": "Scope and interested parties", "standard": ["27001", "42001"],
         "owner": "management representative", "stage": "plan", "evidence": "system register"},
        {"id": "IMS-02", "theme": "Operational access and release controls", "standard": ["27001", "42001"],
         "owner": "control operations", "stage": "do", "evidence": "release and IAM receipts"},
        {"id": "IMS-03", "theme": "AI impact and monitoring", "standard": ["42001"],
         "owner": "AI risk", "stage": "check", "evidence": "evaluation and impact assessment"},
        {"id": "IMS-04", "theme": "Corrective action and leadership review", "standard": ["27001", "42001"],
         "owner": "executive sponsor", "stage": "act", "evidence": "corrective-action register"},
    ]
    finding = {"id": "F-001", "control": "IMS-03", "owner": "AI risk",
               "corrective_action": "Complete the model change impact assessment",
               "state": "open", "evidence_sha256": digest(controls[2]), "independent_retest": "pending"}
    return {"scope": "selected illustrative management controls", "controls": controls,
            "findings": [finding], "management_review": "hold closure for independent evidence",
            "certification": "pending external assessment"}


def annual_loss_comparison(before, after, magnitude_range, *, seed=20261220, draws=5000):
    """Pair annual scenarios on the same sampled opportunities and severity."""
    low, mode, high = magnitude_range
    if not (0 <= after <= before <= 1 and 0 <= low <= mode <= high
            and type(draws) is int and draws > 0):
        raise ValueError("Invalid loss assumptions")
    rng = Random(seed)
    baseline, post = [], []
    for _ in range(draws):
        opportunities = [rng.random() for _ in range(12)]
        magnitude = rng.triangular(low, high, mode)
        baseline.append(sum(number < before for number in opportunities) * magnitude)
        post.append(sum(number < after for number in opportunities) * magnitude)

    def summarize(values):
        ordered = sorted(values)
        return {"expected_usd": round(fmean(values)), "p90_usd": round(ordered[ceil(.9 * len(values)) - 1])}

    return summarize(baseline), summarize(post)


def risk_model():
    seed, draws, annual_control_cost = 20261220, 5000, 45000
    left, right = annual_loss_comparison(.13, .06, (20000, 120000, 600000), seed=seed, draws=draws)
    return {"method": "FAIR-informed scenario using frequency and loss magnitude",
            "scope": "synthetic decision model, inputs require calibration",
            "seed": seed, "trials": draws, "baseline": left, "with_control": right,
            "annual_control_cost_assumed_usd": annual_control_cost,
            "modeled_annual_value_usd": left["expected_usd"] - right["expected_usd"] - annual_control_cost,
            "sensitivity": {"monthly_loss_probability": [.06, .13], "possible_magnitude_usd": [20000, 600000]},
            "finance_review": "pending"}


def leadership():
    capacities = {"platform": 24, "security": 18, "delivery": 16}
    work = [{"task": "boundary review", "team": "security", "days": 8, "priority": 3},
            {"task": "staging deployment", "team": "platform", "days": 14, "priority": 3},
            {"task": "recovery drill", "team": "platform", "days": 12, "priority": 2},
            {"task": "promotion readiness", "team": "security", "days": 10, "priority": 2},
            {"task": "customer discovery", "team": "delivery", "days": 8, "priority": 3}]
    left = dict(capacities)
    scheduled, deferred = [], []
    for row in sorted(work, key=lambda item: -item["priority"]):
        if left[row["team"]] >= row["days"]:
            left[row["team"]] -= row["days"]
            scheduled.append(row)
        else:
            deferred.append(row)
    return {"scope": "fictional cross-team capacity plan", "capacities_days": capacities,
            "scheduled": scheduled, "deferred": deferred, "unallocated_days": left,
            "decision": "reserve recovery lab capacity before opening promotion", "staff_review": "pending"}


def product():
    seats, unit_cost, prices = 30, 14, [20, 30, 45]
    requirements = [
        ("private tenant data", "pinned separation checks", "must"),
        ("audit trail export", "append-only decision receipts", "must"),
        ("assisted onboarding", "measured time to first verified workflow", "should"),
    ]
    return {"assumptions": {"pilot_seats": seats, "monthly_cost_per_seat_usd": unit_cost},
            "discovery": ["What process needs AI?", "Which data can leave the tenant?", "Who approves adoption?"],
            "requirements": [{"need": a, "acceptance": b, "priority": c} for a, b, c in requirements],
            "pricing_scenarios": [{"seat_usd": price, "modeled_monthly_contribution_usd": (price - unit_cost) * seats}
                                  for price in prices],
            "roadmap": ["discover", "pilot with adoption instrumentation", "review willingness to pay", "commercial release decision"],
            "pilot_metrics": ["activation", "weekly returning teams", "verified-value time"],
            "measured_customer_adoption": None, "commercial_approval": "pending"}


def third_party():
    controls = [{"topic": "Identity and logging", "questionnaire_theme": "CAIQ IAM, SIG access governance",
                 "self_assertion": "supported", "evidence": "fixture-access-report", "review": "retest"},
                {"topic": "Data residency", "questionnaire_theme": "CAIQ DSP, SIG privacy",
                 "self_assertion": "supported", "evidence": None, "review": "request evidence"},
                {"topic": "Incident notification", "questionnaire_theme": "CAIQ SEF, SIG incident response",
                 "self_assertion": "supported", "evidence": "fixture-contract-draft", "review": "legal review"}]
    return {"scope": "illustrative themes and original questions; standard questionnaire licensing handled separately",
            "controls": controls, "open_findings": sum(row["review"] != "accepted" for row in controls),
            "disclosure": "pending customer trust approval", "supplier_decision": "conditional hold"}


def multicloud():
    expectations = {
        "AWS": ("AWS Config", "CloudTrail"),
        "Azure": ("Azure Policy", "Activity Log"),
        "GCP": ("Organization Policy", "Cloud Audit Logs"),
    }
    source = {name: {"inventory_configured": True, "audit_enabled": name != "GCP", "owner": name + " platform"}
              for name in expectations}
    rows = [{"provider": name, "services": list(expectations[name]), "owner": state["owner"],
             "inventory_configured": state["inventory_configured"], "audit_enabled": state["audit_enabled"],
             "release": "review" if state["inventory_configured"] and state["audit_enabled"] else "hold",
             "fixture_sha256": digest(state)} for name, state in source.items()]
    return {"scope": "common policy and fixture evidence for three providers",
            "providers": rows, "holds": dict(Counter(row["provider"] for row in rows if row["release"] == "hold")),
            "operating_evidence": "pending approved cloud integration"}
