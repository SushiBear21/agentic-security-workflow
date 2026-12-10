"""Offline, synthetic FedRAMP 20x assurance rehearsal. No authorization claims."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

RULES = {
    "KSI-IAM-AAM": "Automated account lifecycle",
    "KSI-IAM-SNU": "Non-user authentication",
    "KSI-IAM-SUS": "Suspicious privileged activity response",
}
OFFICIAL = {
    "ksi": "https://www.fedramp.gov/2026/providers/20x/a/key-security-indicators/",
    "sdr": "https://www.fedramp.gov/2026/providers/20x/c/security-decision-record/",
    "certification": "https://www.fedramp.gov/2026/providers/20x/c/fedramp-certification/",
}
def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()
def date(value):
    d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("timestamp must have timezone")
    return d.astimezone(timezone.utc)
def assess(fixtures, as_of, max_age_days=7):
    """Fail closed on absent, stale, tampered, failed or drifted observations."""
    outcomes = []
    for key, description in RULES.items():
        item = fixtures.get(key)
        status = "missing"
        if item is not None:
            try:
                observed = date(item["observed_at"])
                age = (as_of - observed).total_seconds()
                if sha(item["observation"]) != item["sha256"]:
                    status = "tampered"
                elif age < 0:
                    status = "future"
                elif age > max_age_days * 86400:
                    status = "stale"
                elif item["observation"].get("desired") != item["observation"].get("actual"):
                    status = "drift"
                elif item.get("result") != "pass":
                    status = "failed"
                else:
                    status = "fixture_pass"
            except (KeyError, TypeError, ValueError, AttributeError):
                status = "invalid"
        outcomes.append({"ksi": key, "objective": description, "status": status,
                         "source": "synthetic_fixture", "independent_verification": "pending"})
    return outcomes
def run(fixtures=None, as_of=None, significant_change=True):
    as_of = as_of or datetime.now(timezone.utc)
    outcomes = assess(fixtures or {}, as_of)
    poam = [{"id": "POAM-" + row["ksi"], "ksi": row["ksi"],
             "finding": row["status"], "owner": "fictional-control-owner",
             "due_date": None, "closure": "pending_independent_retest"}
            for row in outcomes if row["status"] != "fixture_pass"]
    change = {"scenario": "synthetic AI model gateway added to assessment boundary",
              "data_classification": "synthetic_unclassified",
              "affected_assets": ["model-gateway", "identity-service", "logging"],
              "impact_assessment": "required", "security_review": "pending",
              "authorizing_official_decision": "not_provided",
              "deployment_gate": "BLOCKED" if significant_change else "NOT_EXERCISED"}
    sdr = {
        "version": "0.1-synthetic", "last_updated": as_of.isoformat(),
        "source_of_update": "offline-fixture-run",
        "rules": [{"id": "SDR-CSO-MTD", "implementation": "Synthetic metadata only",
                   "verification": "not_independent", "validation": "not_independent"},
                  {"id": "SDR-CSX-KSI", "implementation": "Selected KSI fixture summaries only",
                   "verification": "not_independent", "validation": "not_independent"}],
        "ksi_summaries": [{"id": x["ksi"], "measure": x["objective"],
                           "cycle": "daily_assumed_not_operated",
                           "verification": x["status"], "automation_verification": "not_independent",
                           "validation": "not_independent", "history_30_days": "unavailable",
                           "history_1_year": "unavailable"} for x in outcomes],
        "official_schema_validated": False, "independent_signoff": False
    }
    result = {"kind": "synthetic_fedramp20x_assurance",
              "as_of": as_of.isoformat(), "sources": OFFICIAL,
              "target_class": "A_rehearsal_not_complete_class_A_coverage",
              "ksi": outcomes, "poam": poam, "significant_change": change,
              "sdr": sdr,
              "oscal": {"status": "not_validated_by_official_schema",
                        "source": "existing PR46 draft component definition"},
              "il5_il6_roadmap": [
                  {"step": "Define DoD mission, data categorization and impact level", "status": "not_started"},
                  {"step": "Select authorized DoD cloud region/service and inheritance boundary", "status": "not_started"},
                  {"step": "Document DISA SRG overlays, connectivity, personnel and cryptography", "status": "not_started"},
                  {"step": "Independent assessment, DoD sponsorship and authorization decision", "status": "not_started"}],
              "gate": "BLOCKED" if poam or significant_change else "LAB_ELIGIBLE_NOT_AUTHORIZED",
              "limitations": ["Only three selected KSI examples; not full class coverage",
                              "One fixture per KSI; not persistent automated validation",
                              "No real AWS observations, OSCAL schema validation, SDR submission or independent approval",
                              "IL5/IL6 roadmap is conceptual, not classified or DoD authorized"]}
    result["sha256"] = sha(result)
    return result
def main():
    p = argparse.ArgumentParser()
    p.add_argument("--input")
    p.add_argument("--output", default="fedramp20x-export/report.json")
    p.add_argument("--as-of", default="2026-12-06T21:00:00Z")
    args = p.parse_args()
    payload = json.loads(Path(args.input).read_text()) if args.input else {}
    report = run(payload.get("evidence", {}), date(args.as_of))
    dest = Path(args.output)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(report["gate"], len(report["poam"]))
if __name__ == "__main__":
    main()
