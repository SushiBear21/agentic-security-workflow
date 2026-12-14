"""Build and schema-validate a synthetic FedRAMP 20x Class A review packet."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from app.workflow import digest
from labs.fedramp20x_assurance import date, run, sha
from labs.fedramp_schemas import SCHEMAS, validators
from labs.governance_crosswalk import build, oscal_component

AS_OF = "2026-12-10T18:00:00Z"
CATALOG = "https://www.fedramp.gov/2026/providers/20x/a/key-security-indicators/"
# ID, selection, accountable role, objective, and distinct observations in this lab.
INDICATORS = {
    "KSI-CMT-LMC": ("required", "Logging Engineering", "Monitor changes to the service",
                    ("change_event_present", "change_alert_routed")),
    "KSI-CNA-RNT": ("required", "Network Security", "Limit ingress and egress",
                    ("approved_path_allowed", "unapproved_path_blocked")),
    "KSI-SVC-SIN": ("required", "Cloud Security", "Protect stored and transmitted information",
                    ("storage_encryption_enabled", "transport_encryption_verified")),
    "KSI-IAM-AAM": ("selected optional", "Identity Engineering", "Automate account lifecycle",
                    ("test_account_granted", "test_account_revoked")),
    "KSI-IAM-SNU": ("selected optional", "Identity Engineering", "Secure non-user authentication",
                    ("identity_scope_verified", "expired_credential_denied")),
    "KSI-IAM-SUS": ("selected optional", "Incident Response", "Respond to suspicious privileged activity",
                    ("suspicious_activity_routed", "test_account_secured")),
    "KSI-MLA-EVC": ("selected optional", "Cloud Security", "Evaluate service configuration",
                    ("configuration_matches_baseline", "known_drift_detected")),
    "KSI-SVC-VRI": ("selected optional", "Release Engineering", "Validate resource integrity",
                    ("expected_digest_matches", "modified_resource_rejected")),
}


def group_observations(evidence, as_of):
    grouped = defaultdict(dict)
    for envelope in evidence:
        record = envelope["record"]
        if sha(record) != envelope["sha256"] or record["source"] != "synthetic_fixture":
            raise ValueError("Invalid or non-fixture observation")
        observed = date(record["observed_at"])
        key = record["ksi"]
        if observed > as_of or key not in INDICATORS:
            raise ValueError("Future timestamp or unknown KSI")
        if observed.date() in grouped[key]:
            raise ValueError("Duplicate UTC day for this KSI")
        checks = record["checks"]
        if set(checks) != set(INDICATORS[key][3]) or any(type(v) is not bool for v in checks.values()):
            raise ValueError("Each named check requires one Boolean observation")
        grouped[key][observed.date()] = (record, envelope["sha256"])
    return grouped


def demo_observations(as_of):
    """One deliberately failed baseline and one clean retest, both synthetic."""
    rows = []
    for key, (_, _, _, names) in INDICATORS.items():
        for age in (1, 0):
            checks = dict.fromkeys(names, True)
            if age and key == "KSI-CNA-RNT":
                checks[names[1]] = False
            record = {"ksi": key, "observed_at": (as_of - timedelta(days=age)).isoformat(),
                      "checks": checks, "source": "synthetic_fixture"}
            rows.append({"record": record, "sha256": sha(record)})
    return rows


def monitoring_observations(as_of):
    """Exercise missing, stale, failed and passing states in one monitoring cycle."""
    rows = []
    for envelope in demo_observations(as_of):
        record = envelope["record"]
        current = date(record["observed_at"]).date() == as_of.date()
        if record["ksi"] == "KSI-IAM-AAM" or (record["ksi"] == "KSI-SVC-SIN" and current):
            continue
        if record["ksi"] == "KSI-IAM-SNU" and current:
            record["checks"]["expired_credential_denied"] = False
        rows.append({"record": record, "sha256": sha(record)})
    return rows


def history(readings, cutoff, window):
    in_window = [readings[day] for index in range(window)
                 if (day := cutoff - timedelta(days=index)) in readings]
    passed = sum(all(record["checks"].values()) for record, _ in in_window)
    observed = len(in_window)
    return {"expected_days": window, "observed_fixture_days": observed, "missing_days": window - observed,
            "passed_days": passed, "failed_days": observed - passed, "operational_history": False}


def shared_reference(envelope):
    if envelope is None:
        return None
    record = envelope["record"]
    if (digest(record) != envelope["sha256"]
            or record["schema"] != "portfolio-aws-evidence-v1" or record["aws_api_calls"] != 0):
        raise ValueError("Expected an intact synthetic shared AWS index")
    return {"revision": record["revision"], "sha256": envelope["sha256"],
            "environment": record["environment"], "controls": record["design_checks"],
            "conmon_manifest_sha256": record["package_manifest_sha256"],
            "counts_toward_fixture_checks": False}


def build_report(as_of, evidence, aws_index=None):
    if as_of.utcoffset() is None:
        raise ValueError("The cutoff requires a timezone")
    as_of = as_of.astimezone(timezone.utc)
    rows, poam = [], []
    grouped = group_observations(evidence, as_of)
    day = as_of.date()
    for key, (selection, owner, objective, checks) in INDICATORS.items():
        observations = grouped[key]
        latest, latest_sha = observations.get(day, (None, None))
        failed = [(d, entry) for d, entry in observations.items()
                  if not all(entry[0]["checks"].values())]
        most_recent = observations[max(observations)][0] if observations else None
        age = (as_of - date(most_recent["observed_at"])).total_seconds() if most_recent else None
        if latest is None:
            status = "stale" if most_recent else "missing"
        else:
            status = "fixture_pass" if all(latest["checks"].values()) else "failed"
        rows.append({
            "id": key, "selection": selection, "owner": owner, "objective": objective,
            "checks": list(checks), "status": status, "latest": latest, "latest_sha256": latest_sha,
            "freshness": {"rule": "observation required on the current UTC day",
                          "age_seconds": age, "fresh": latest is not None,
                          "last_observed_at": most_recent["observed_at"] if most_recent else None},
            "history": {str(days): history(observations, day, days) for days in (30, 365)},
            "independent_verification": "pending",
        })
        if status != "fixture_pass" or failed:
            baseline = max(failed, default=None, key=lambda entry: entry[0])
            retest = None
            if baseline is not None and baseline[0] < day and status == "fixture_pass":
                retest = {"observed_at": latest["observed_at"], "sha256": latest_sha,
                          "result": "fixture_pass", "closure": "pending_review"}
            poam.append({
                "id": "LAB-" + key, "ksi": key, "owner": owner,
                "finding": {
                    "fixture_pass": "Prior fixture check failed",
                    "failed": "Current fixture check failed",
                    "stale": "Latest observation predates the current UTC day",
                    "missing": "Current fixture evidence missing",
                }[status],
                "risk": objective + " remains unverified",
                "due": (day + timedelta(days=14)).isoformat(),
                "action": "Capture or correct and retest both checks",
                "baseline_sha256": baseline[1][1] if baseline else None, "retest": retest,
                "closure": "pending_independent_review",
            })
    change = run(as_of=as_of)["significant_change"]
    return {
        "scope": "synthetic 20x Class A review packet", "as_of": as_of.isoformat(),
        "monitoring_counts": dict(sorted(Counter(row["status"] for row in rows).items())),
        "ksi_matrix": rows, "poam": poam, "shared_aws_index": shared_reference(aws_index),
        "gate": "BLOCKED", "independent_verification": "pending",
        "authorized": False, "significant_change": change,
    }


def sdr_document(report):
    rows = report["ksi_matrix"]
    return {
        "certificationPackageOverviewUri": "https://portfolio-example.invalid/cpo.json",
        "metadata": {"version": "0.2.0-synthetic", "lastUpdated": report["as_of"],
                     "updateSource": "Offline synthetic Class A fixture exercise"},
        "fedRampRequirements": [
            {"frrID": "SDR-CSO-FRR", "frrImplementationStatus": "Partially Implemented",
             "frrImplementation": [
                 "Illustrative scope only. Unassessed rules and unresolved artifact links leave residual evidence gaps."]},
            {"frrID": "SDR-CSO-MTD", "frrImplementationStatus": "Partially Implemented",
             "frrImplementation": ["Metadata identifies the version, update time and fictional source."]},
            {"frrID": "SDR-CSX-KSI", "frrImplementationStatus": "Partially Implemented",
             "frrImplementation": ["Selected Class A indicators are tracked. Independent verification is pending."]},
        ],
        "keySecurityIndicators": [{
            "ksiId": row["id"], "ksiImplementationStatus": "Partially Implemented",
            "ksiImplementation": [row["objective"] + ". Current lab result: " + row["status"],
                                  "Daily UTC collection model. Operating evidence remains unavailable."],
            "ksiValidation": ["Synthetic fixture only; production effectiveness is unverified."],
            "ksiAssessment": [],
            "ksiTests": row["checks"],
            "ksiEvidence": [{
                "evidenceType": "Report", "evidenceDescription": "Synthetic observation",
                "evidenceText": "SHA-256 " + row["latest_sha256"],
                "lastUpdated": date(row["latest"]["observed_at"]).date().isoformat(),
            }] if row["latest"] else [],
        } for row in rows],
    }


def markdown(report, sdr):
    lines = [
        "# Synthetic Security Decision Record", "",
        f"Version {sdr['metadata']['version']}. Updated {report['as_of']}. "
        f"Source {sdr['metadata']['updateSource']}.",
        "", "Deployment remains blocked. Independent verification is pending.",
        "The package overview URI is a fixture placeholder.", "",
        "| Indicator | Class A selection | Owner | Current fixture | 30-day coverage |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in report["ksi_matrix"]:
        observed = row["history"]["30"]["observed_fixture_days"]
        lines.append(f"| {row['id']} | {row['selection']} | {row['owner']} | {row['status']} | {observed}/30 |")
    lines.extend(("", "## Decisions by rule", ""))
    for row in sdr["fedRampRequirements"]:
        lines.append(f"- **{row['frrID']}** — {row['frrImplementation'][0]}")
    lines.extend(("", "## Indicator evidence and retests", ""))
    for indicator, row in zip(sdr["keySecurityIndicators"], report["ksi_matrix"], strict=True):
        lines.append(f"- **{row['id']}** — " + " ".join(indicator["ksiImplementation"]) +
                     " " + indicator["ksiValidation"][0])
    for item in report["poam"]:
        lines.append(f"- **{item['id']}** — {item['finding']}. Owner {item['owner']}. "
                     f"Target {item['due']}. {item['action']}.")
    lines.extend(("", f"[Official Class A catalog]({CATALOG})", ""))
    return "\n".join(lines)


def export(output, schema_dir, report):
    schema_validators = validators(schema_dir)
    payloads = {"sdr": sdr_document(report),
                "oscal": oscal_component(build(date(report["as_of"])))}
    for name, payload in payloads.items():
        schema_validators[name].validate(payload)
    files = {
        "class-a-report.json": report, "sdr-synthetic.json": payloads["sdr"],
        "oscal-component-synthetic.json": payloads["oscal"],
        "schema-validation.json": {
            "scope": "JSON Schema, including registered format checks",
            "validated": {name: {"document_sha256": sha(payload),
                                "schema_sha256": SCHEMAS[name]["sha256"],
                                "schema_url": SCHEMAS[name]["url"]}
                          for name, payload in payloads.items()},
            "sdr_common_definitions_sha256": SCHEMAS["common"]["sha256"],
            "independent_verification": "pending",
        },
    }
    output.mkdir(parents=True, exist_ok=False)
    for name, payload in files.items():
        (output / name).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (output / "sdr-synthetic.md").write_text(markdown(report, payloads["sdr"]), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--as-of", default=AS_OF, help="ISO timestamp or now")
    parser.add_argument("--aws-index", type=Path)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--observations", type=Path)
    source.add_argument("--demo", action="store_true")
    source.add_argument("--monitoring-demo", action="store_true", help="Mix all four monitoring states")
    args = parser.parse_args()
    as_of = datetime.now(timezone.utc) if args.as_of == "now" else date(args.as_of)
    observations = []
    if args.observations:
        observations = json.loads(args.observations.read_text(encoding="utf-8"))
    elif args.demo:
        observations = demo_observations(as_of)
    elif args.monitoring_demo:
        observations = monitoring_observations(as_of)
    aws_index = json.loads(args.aws_index.read_text(encoding="utf-8")) if args.aws_index else None
    report = build_report(as_of, observations, aws_index)
    export(args.output, args.schema_dir, report)
    print(json.dumps({"gate": report["gate"], "indicators": len(report["ksi_matrix"]),
                      "current_fixture_pass": sum(r["status"] == "fixture_pass" for r in report["ksi_matrix"]),
                      "monitoring_counts": report["monitoring_counts"], "poam": len(report["poam"]), "schemas_validated": ["sdr", "oscal"]}))


if __name__ == "__main__":
    main()
