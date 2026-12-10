"""Build a simulated federal modernization decision pack from the existing executive lab."""
import argparse
import json
from pathlib import Path

from app.workflow import digest
from tower.executive_platform import analyze, FIXTURE, validate

# All amounts are hypothetical USD, expressed as integer thousands in the model.
BUDGET = {
    "CDM and EDR": (1500, 3500, 3000, 1000),
    "Zero Trust": (1000, 2500, 3000, 1500),
    "Cloud security and logging": (1500, 2500, 2000, 1000),
    "AI gateway and agent identity": (500, 1500, 2500, 500),
    "Delivery and assurance": (1500, 2000, 2500, 1000),
}
PHASES = ("Mobilize", "Pilot", "Scale", "Transition")


def business_case():
    ceiling = sum(map(sum, BUDGET.values()))
    cut = ceiling * 12 // 100
    protected = ("core EDR", "identity boundaries", "organization logging", "incident response")
    proposed_deferrals = {"additional AI cohorts": 2200, "optional connectors": 1500,
                          "extended dashboards": 800}
    return {
        "units": "hypothetical USD thousands",
        "approved_planning_ceiling": ceiling,
        "phased_funding": dict(zip(PHASES, map(sum, zip(*BUDGET.values())), strict=True)),
        "workstreams": BUDGET,
        "sourcing": {"duplicated_run_cost": 6400, "consolidated_run_cost": 4300,
                     "one_time_exit_and_migration": 500, "net_scenario_savings": 6400 - 4300 - 500},
        "forecast_overrun": {"forecast": ceiling + 1200, "variance": 1200,
                             "variance_rate": round(1200 / ceiling, 4)},
        "budget_cut": {"cut": cut, "revised_ceiling": ceiling - cut, "defer": proposed_deferrals,
                       "protected": protected, "reserve": sum(proposed_deferrals.values()) - cut},
        "vendor": {"cor_owner": "Fixture COR", "period": "Monthly",
                   "service_target": .99, "observed_fixture": .94,
                   "decision": "Request corrective action and validate cure evidence before recommending acceptance",
                   "contract_change_authority": "Contracting Officer"},
    }


def assemble():
    source = validate(json.loads(FIXTURE.read_text(encoding="utf-8")))
    claims = analyze(source)
    case = business_case()
    report = {
        "scope": "fictional federal modernization portfolio",
        "fixture_revision_sha256": digest(source),
        "funding": case,
        "portfolio_health": {"milestones_at_risk": len({c["issue"] for c in claims
                                                      if c["claim"] in {"blocked", "overdue", "high_risk"}}),
                             "completed": sum(r["status"] == "done" for r in source["issues"]),
                             "total": len(source["issues"]), "traceable_signals": claims},
        "outcomes": [
            {"kpi": "Managed endpoint coverage", "baseline": "82%", "target": "97%",
             "denominator": "eligible inventory", "owner": "CDM lead", "actual": None},
            {"kpi": "High-risk access with required policy", "baseline": "60%", "target": "95%",
             "denominator": "high-risk access population", "owner": "Identity lead", "actual": None},
            {"kpi": "Unauthorized tool side effects", "baseline": "unmeasured", "target": "0",
             "denominator": "denied requests in acceptance suite", "owner": "AI security lead", "actual": None},
        ],
        "tabletops": [
            {"scenario": "Endpoint incident during AI pilot", "decision": "Pause candidate and retain stable route",
             "tradeoff": "Delayed pilot expansion protects recovery and forensic evidence", "owner": "CISO",
             "exit": "Validate baseline recovery and review evidence before resuming"},
            {"scenario": "Vendor misses service target", "decision": case["vendor"]["decision"],
             "tradeoff": "Maintain service during remediation while preserving remedies", "owner": "Fixture COR",
             "exit": "Contracting Officer disposition after corrective-action retest"},
            {"scenario": "12% funding reduction", "decision": "Defer additional cohorts, connectors and dashboards",
             "tradeoff": "Protect security baseline and retain $180K fictional reserve", "owner": "Executive sponsor",
             "exit": "Rebaseline with finance and contracting and review monthly variance"},
        ],
        "acceptance": "pending independent review",
    }
    return {**report, "sha256": digest(report)}


def brief(report):
    funding = report["funding"]
    return f"""# Executive decision brief

**Fictional federal case study · 15 months · ${funding['approved_planning_ceiling'] / 1000:g}M planning ceiling**

Fund a phased CDM, EDR, Zero Trust, cloud security and bounded AI modernization.
Release funds by milestone after security, delivery, and contracting review.

| Decision | Proposed action |
| --- | --- |
| Funding | Commit by phase. Review the $1.2M overrun scenario before expanding scope. |
| Sourcing | Evaluate consolidation with explicit exit and migration costs. Scenario net savings are $1.6M. |
| Assurance | Require access, logging, incident recovery and exact approval evidence before rollout. |
| Downside | A 12% reduction defers $4.5M of scope and protects the core control baseline. |

The simulated control tower reports {report['portfolio_health']['completed']}/{report['portfolio_health']['total']} work items complete.
Targets are 97% managed endpoint coverage, 95% required policy on high-risk access, and zero unauthorized tool side effects in the acceptance suite.
The fictional numbers and decisions describe a scenario. Independent acceptance remains pending.

[Detailed implementation and career guidance](https://github.com/SushiBear21/agentic-security-workflow/blob/portfolio/executive-modernization-44/docs/portfolio/executive-modernization.md)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = assemble()
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "modernization-case.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (args.output / "executive-brief.md").write_text(brief(report), encoding="utf-8")
    print(json.dumps({"ceiling_usd_thousands": report["funding"]["approved_planning_ceiling"],
                      "budget_cut_reserve_usd_thousands": report["funding"]["budget_cut"]["reserve"],
                      "tabletops": len(report["tabletops"])}))


if __name__ == "__main__":
    main()
