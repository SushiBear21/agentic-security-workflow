"""Execute portfolio acceptance rehearsals over inert, fictional inputs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess
from time import perf_counter_ns

from app.workflow import digest
from labs.acquisition_intelligence import OPTIONS, REQUIREMENTS, evaluate, recommend
from labs.ai_defense_evaluation import evaluate as evaluate_agent
from labs.ot_governance import program
from labs.practice_director import build
from labs.zero_trust_program import build as zero_trust
from tower.detection_maturity import fixtures, triage

GDIT = "https://gdit.wd5.myworkdayjobs.com/external_career_site/job/any-location--remote/senior-director--cyber-defense---network-operations_rq232929-1"


def practice():
    cases = [triage(event) for event in fixtures()]
    queries = [row["event"]["uid"] for row in reversed(cases)]
    timings = {}
    for name in ("scan", "indexed"):
        samples = []
        for _ in range(31):
            start = perf_counter_ns()
            if name == "scan":
                resolved = [next(row["alert"] for row in cases if row["event"]["uid"] == key)
                            for key in queries]
            else:
                index = {row["event"]["uid"]: row["alert"] for row in cases}
                resolved = [index[key] for key in queries]
            samples.append(perf_counter_ns() - start)
            if resolved != [row["alert"] for row in reversed(cases)]:
                raise ValueError("Triage lookup strategies returned inconsistent findings")
        timings[name] = median(samples)
    base = build()["baseline"]
    return {
        "contract_count": len(base["contracts"]), "modeled_annual_revenue_usd": base["annual_revenue_usd"],
        "planned_fte": base["fte"],
        "machine_timing": {"queries_per_trial": len(queries), "trials_per_path": 31,
                           "median_ns": timings, "same_results": True,
                           "scope": "local case lookup including index construction; excludes people and incident response"},
        "career_mapping": {"source": GDIT,
                           "observed_theme": "Build and scale a public-sector cyber defense practice",
                           "matching_exercise": ["contract delivery governance", "staffing capacity", "P&L and recompete planning"]},
        "acceptance": "independent practice and finance disposition pending",
    }


def cutover(current, *, approved, audit_healthy, canary_passed):
    if approved is not True or audit_healthy is not True or canary_passed is not True:
        return {"decision": "hold or restore baseline", "active": current}
    return {"decision": "fixture cutover allowed", "active": "conditional-access-pilot"}


def rollout():
    report = zero_trust()
    active = "approved-baseline"
    checks = [
        cutover(active, approved=False, audit_healthy=True, canary_passed=True),
        cutover(active, approved=True, audit_healthy=False, canary_passed=True),
        cutover(active, approved=True, audit_healthy=True, canary_passed=False),
        cutover(active, approved=True, audit_healthy=True, canary_passed=True),
    ]
    if [row["active"] for row in checks] != [active, active, active, "conditional-access-pilot"]:
        raise ValueError("Zero Trust transition gates did not hold")
    metrics = report["dashboard"]
    return {"units": metrics["units"], "waves": metrics["planned_waves"],
            "budget_usd": report["total_budget_usd"], "eligible_endpoints": metrics["eligible_endpoints"],
            "baseline_coverage_modeled": metrics["baseline_managed_endpoints"] / metrics["eligible_endpoints"],
            "target_coverage_modeled": metrics["target_managed_endpoints"] / metrics["eligible_endpoints"],
            "transitions": checks, "deployment_status": "fictional gate rehearsal"}


def evaluation(rag):
    cases = rag["cases"]
    if (len(cases) != 7 or len({row["case"] for row in cases}) != 7
            or rag["live_model_calls"] != 0 or any(
                row["actual"] != row["expected"] or row["fixture_model_calls"] != row["expected_fixture_model_calls"]
                for row in cases)):
        raise ValueError("Pinned RAG evaluation did not match its expected outcomes")
    bounded = evaluate_agent()
    return {"rag_source_sha256": digest(rag), "rag_cases": len(cases),
            "rag_negative_cases": sum(row["expected"] != "answered" for row in cases),
            "rag_false_blocks": rag["benign_false_blocks"], "rag_unexpected_answers": rag["unexpected_answers"],
            "bounded_context_baseline": bounded["baseline"],
            "bounded_context_retest": bounded["reviewed_context_retest"],
            "scope": "inert regression and policy cases; live adversarial testing remains pending"}


def acquisition():
    record = recommend()
    recommended = record["proposal"]["recommendation"]["options"]
    required = {row[3] for row in REQUIREMENTS}
    alternatives = [row for row in OPTIONS if row[0] in recommended]
    base = OPTIONS[:3]
    results = []
    for label, extra in (("baseline", 0), ("transition escalation", 750000), ("high migration cost", 2500000)):
        comparison = evaluate(alternatives, required)
        saving = evaluate(base, required)["cost_usd"] - comparison["cost_usd"] - extra
        results.append({"scenario": label, "transition_increment_usd": extra, "net_savings_usd": saving,
                        "recommendation": "submit for review" if saving > 0 else "retain current portfolio"})
    return {"source_proposal_sha256": record["sha256"], "proposed_options": recommended,
            "scenarios": results, "purchase_authorized": False, "approval": "held for procurement reviewer"}


def resume(safety_verified, visibility_restored, incident_owner_approved):
    return "exercise resume" if all(value is True for value in (
        safety_verified, visibility_restored, incident_owner_approved)) else "hold and escalate"


def ot():
    report = program()
    checks = [
        resume(False, True, True),
        resume(True, False, True),
        resume(True, True, False),
        resume(True, True, True),
    ]
    if checks != ["hold and escalate"] * 3 + ["exercise resume"]:
        raise ValueError("OT tabletop accepted an incomplete resume")
    return {"baseline": report["final_baseline"], "draft_watchlist": report["draft_watchlist"],
            "modeled_risk": report["risk_model"], "tabletop_gates": checks,
            "scope": "management rehearsal; safety and operations owner sign-offs pending"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rag", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    reports = {"practice": practice(), "zero_trust": rollout(),
               "ai_evaluation": evaluation(json.loads(args.rag.read_bytes())),
               "acquisition": acquisition(), "ot": ot()}
    args.output.mkdir(parents=True, exist_ok=False)
    for name, report in reports.items():
        (args.output / f"{name}-acceptance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    (args.output / "CHECKED_OUT_SHA").write_text(revision + "\n", encoding="ascii")
    manifest = "".join(f"{sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(args.output.iterdir()))
    (args.output / "SHA256SUMS").write_text(manifest, encoding="ascii")
    print(json.dumps({"practice_timing": reports["practice"]["machine_timing"],
                      "zero_trust_gate_trials": len(reports["zero_trust"]["transitions"]),
                      "rag_cases": reports["ai_evaluation"]["rag_cases"],
                      "acquisition_scenarios": len(reports["acquisition"]["scenarios"]),
                      "ot_gate_trials": len(reports["ot"]["tabletop_gates"])}))


if __name__ == "__main__":
    main()
