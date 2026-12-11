"""Risk and readiness exercise for a fictional water service using abstract assets."""
FINAL = "https://csrc.nist.gov/pubs/sp/800/82/r3/final"
DRAFT = "https://csrc.nist.gov/pubs/sp/800/82/r4/ipd"

ASSETS = (
    ("OT-01", "Monitoring station", "Operations", True, 5, 4, 2, "AC-4"),
    ("OT-02", "Local process controller", "Operations", True, 5, 3, 2, "CM-8"),
    ("OT-03", "Operations historian", "Data Services", True, 4, 4, 2, "SC-7"),
    ("OT-04", "Engineering workstation", "Engineering", True, 4, 3, 2, "AC-17"),
    ("OT-05", "Maintenance gateway", "Field Services", False, 5, 4, 2, "CM-8"),
    ("OT-06", "Recovery archive", "Continuity", True, 5, 3, 1, "CP-9"),
)

ACTIONS = ("Identify the affected service and notify operations leadership",
           "Have operations confirm safe service status before considering containment",
           "Preserve evidence and test recovery against the approved continuity criteria",
           "Have the safety lead and incident commander authorize resumption")


def program():
    register = [
        {"id": ident, "asset_type": kind, "owner": owner, "discovered_baseline": known,
         "service_impact": criticality, "likelihood": likelihood, "target_likelihood": target,
         "baseline_risk": criticality * likelihood, "target_risk": criticality * target,
         "overlay_reference": control, "validation": "pending",
         "treatment": "Reconcile owners and validate safeguards in a planned review"}
        for ident, kind, owner, known, criticality, likelihood, target, control in ASSETS
    ]
    register.sort(key=lambda row: (-row["baseline_risk"], row["id"]))
    before = sum(row["baseline_risk"] for row in register)
    target = sum(row["target_risk"] for row in register)
    return {
        "scope": "fictional water service risk program; tabletop only",
        "final_baseline": {"revision": 3, "status": "final", "source": FINAL,
                           "approach": "Selected OT overlay mappings, asset accountability, segmentation and recovery"},
        "draft_watchlist": {"revision": 4, "status": "initial public draft", "source": DRAFT,
                            "themes": ["CSF 2.0 Govern alignment", "OT-to-enterprise risk rollup",
                                       "Strengthened asset management and monitoring",
                                       "Additional architecture guidance for management functions"]},
        "inventory": {"fixture_population": len(register),
                      "baseline_identified": sum(row["discovered_baseline"] for row in register),
                      "target_identified": len(register), "collection": "Synthetic passive inventory and owner reconciliation"},
        "risk_register": register,
        "risk_model": {"method": "sum of fictional likelihood × service impact, ordinal planning scale",
                       "baseline_score": before, "target_score": target,
                       "modeled_reduction_rate": round((before - target) / before, 4),
                       "verified_reduction": None},
        "segmentation_governance": [
            {"boundary": "enterprise to operations", "default": "deny", "reviewer": "Operations and Security"},
            {"boundary": "maintenance to operations", "default": "deny", "reviewer": "Operations and Safety"},
            {"boundary": "operations reporting", "default": "approved information flows only", "reviewer": "Data Owner"},
        ],
        "incident_tabletop": {"trigger": "Fictional loss of monitoring visibility", "decisions": ACTIONS,
                              "success_criterion": "Safety state, evidence custody, restored visibility and authorized resume",
                              "actual_recovery": "not exercised"},
        "review": {"operations": "pending", "safety": "pending", "independent": "pending"},
    }
