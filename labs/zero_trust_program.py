"""Fictional 12-unit Zero Trust delivery, investment and governance exercise."""
PILLARS = ("identity", "endpoints", "network", "applications", "data")
LEVELS = ("traditional", "initial", "advanced", "optimal")
WAVES = (
    {"year": 1, "name": "Inventory and pilot", "unit_count": 3, "budget_usd": 7_200_000,
     "gate": "Reconcile device and identity inventories and prove the rollback procedure",
     "acquisition": "Review existing identity and endpoint vehicles; request portability demonstrations"},
    {"year": 2, "name": "Scale access policy", "unit_count": 5, "budget_usd": 9_600_000,
     "gate": "Verify managed-device signals and approved inter-zone paths before cutover",
     "acquisition": "Evaluate license sizing and shared-service alternatives using pilot consumption"},
    {"year": 3, "name": "Finish and sustain", "unit_count": 4, "budget_usd": 6_400_000,
     "gate": "Finish data access reviews, measure exceptions and transfer runbooks to operations",
     "acquisition": "Exercise an option after acceptance, or recompete based on measured performance"},
)


def build():
    units = []
    for index in range(12):
        wave = 1 if index < 3 else 2 if index < 8 else 3
        base = {(pillar): (index + position) % 2 for position, pillar in enumerate(PILLARS)}
        target = {pillar: min(3, score + 1 + (pillar in {"identity", "endpoints"}))
                  for pillar, score in base.items()}
        nodes = 120 + 15 * index
        units.append({
            "unit": f"UNIT-{index + 1:02}", "wave": wave, "owner": f"Component Lead {index + 1:02}",
            "baseline": {pillar: LEVELS[value] for pillar, value in base.items()},
            "target": {pillar: LEVELS[value] for pillar, value in target.items()},
            "eligible_endpoints": nodes, "managed_baseline": nodes * (7 + index % 2) // 10,
            "managed_target": (nodes * 95 + 99) // 100, "actual": None,
        })
    return {
        "scope": "12 fictional business units; planning inputs and targets",
        "reference": "https://csrc.nist.gov/pubs/sp/800/207/final",
        "maturity_source": "https://www.cisa.gov/resources-tools/resources/zero-trust-maturity-model",
        "unit_assessments": units, "roadmap": WAVES,
        "total_budget_usd": sum(wave["budget_usd"] for wave in WAVES),
        "architecture_decisions": [
            {"decision": "Central identity governance with component-owned entitlements",
             "reason": "Manage account lifecycle, privileged access and exception ownership",
             "rollback": "Restore the last reviewed entitlement policy and recheck privileged sessions"},
            {"decision": "Require endpoint posture and segment access by application boundary",
             "reason": "Limit access to approved identities and managed devices",
             "rollback": "Stop expansion and restore the previous pilot access policy"},
            {"decision": "Evaluate cloud access and data controls on each approved path",
             "reason": "Use application and data sensitivity alongside role and posture",
             "rollback": "Keep the prior route until the component validates availability and evidence"},
        ],
        "dashboard": {"units": len(units), "planned_waves": [3, 5, 4],
                      "eligible_endpoints": sum(u["eligible_endpoints"] for u in units),
                      "baseline_managed_endpoints": sum(u["managed_baseline"] for u in units),
                      "target_managed_endpoints": sum(u["managed_target"] for u in units),
                      "operating_coverage": None},
        "decision": "pilot approval pending",
    }
