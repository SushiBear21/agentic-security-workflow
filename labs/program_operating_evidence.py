"""Publish the six workstreams together with their evidence and open decisions."""
import argparse
from hashlib import sha256
from html import escape
import importlib.util
import json
import os
from pathlib import Path

from app.workflow import digest
from labs.architecture_program import test_summary
from labs.delivery_evidence import ci_metrics, delivery_performance, jira_dependencies, release
from labs.operating_metrics import adoption, practice, soc
from labs.trust_evidence import packet


def read(path):
    return json.loads(path.read_bytes())


def ask(proposal, checksum):
    print(json.dumps(proposal))
    return input("Type APPROVE " + checksum + " to simulate containment, or press Enter to deny.\n") == "APPROVE " + checksum


def build(args):
    evidence = args.evidence
    runtime = read(evidence / "container-runtime.json")
    architecture = test_summary(evidence / "terraform-reference.jsonl")
    budget = test_summary(evidence / "terraform-budget.jsonl")
    ci = ci_metrics(read(args.ci_jobs))
    if not ci["rows"]:
        raise ValueError("The executive packet requires measured CI records")
    if args.jira_export and not args.jira_issue:
        raise ValueError("Provide a release issue key for the Jira export")
    dependencies = jira_dependencies(read(args.jira_export or args.jira_demo), args.jira_issue or "LAB-17")
    candidate = args.revision or ci["rows"][-1]["checkout"]
    release_gate = release(candidate, ci, dependencies, read(args.approval) if args.approval else None)
    spec = importlib.util.spec_from_file_location("portfolio_pinned_detection_maturity", args.soc_source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    result = {
        "platform": {"target": "AWS ECS staging", "deployment_status": "awaiting approved AWS execution",
                     "runtime_gates": runtime["gates"], "terraform_landing_zone": architecture,
                     "terraform_budget": budget, "monitoring": "fixture-traced CloudTrail and Config",
                     "rollback": "ECS fixture tests; SQLite packaged runtime recovery",
                     "aws_resources_provisioned": 0},
        "governance": packet(read(evidence / "audit.json")),
        "delivery": {"ci": ci, "jira_source": "supplied export" if args.jira_export else "synthetic Jira export",
                     "release": release_gate,
                     "dora": delivery_performance(read(args.deployments) if args.deployments else None)},
        "soc": soc(module, ask if args.operator else None),
        "transformation": adoption(read(evidence / "executive/executive-report.json"),
                                   read(evidence / "closeout/transformation.json")),
        "practice": practice(read(args.practice)),
    }
    recovery = read(evidence / "soc-recovery-source.json")
    if digest(recovery["record"]) != recovery["sha256"]:
        raise ValueError("SOC recovery evidence digest mismatch")
    recovery_record = recovery["record"]
    result["soc"]["endpoint_recovery_rehearsal"] = {
        "source_sha256": recovery["sha256"], "source_revision": recovery_record["model_revision"],
        "scope": recovery_record["scope"],
        "detection_to_containment_seconds": recovery_record["detection_to_containment_seconds"],
        "containment_to_validated_recovery_seconds": recovery_record["containment_to_validated_recovery_seconds"],
        "incident_review": recovery_record["post_incident_review"],
    }
    if not all(runtime["gates"].values()):
        raise ValueError("Offline release runtime gates failed")
    return result


def dashboard(records):
    p, g, d, s, t, f = (records[key] for key in
                        ("platform", "governance", "delivery", "soc", "transformation", "practice"))
    dora_lines = [d["dora"]["status"]]
    labels = {"deployment_frequency_per_week": "Deployments per week",
              "median_change_lead_seconds": "Median change lead time (s)",
              "median_failed_deployment_recovery_seconds": "Median failed deployment recovery (s)",
              "change_fail_rate": "Change fail rate",
              "deployment_rework_rate": "Deployment rework rate"}
    for key, value in (d["dora"]["metrics"] or {}).items():
        observed = "unavailable" if value is None else (
            f"{value:.1%}" if key.endswith("_rate") else f"{value:.2f}")
        dora_lines.append(f"{labels[key]} · {observed}")
    detected = "unavailable" if s["mttd_us"] is None else f"{s['mttd_us']:.2f} µs"
    responded = "unavailable" if s["mttr_us"] is None else f"{s['mttr_us']:.2f} µs"
    sections = (
        ("platform", "Production AI security platform", [
            p["deployment_status"], f"{sum(p['runtime_gates'].values())} packaged runtime gates passed"]),
        ("governance", "AI governance control tower", [
            f"{len(g['controls'])} selected mappings", f"{len(g['remediation'])} tracked findings",
            g["customer_disclosure"]]),
        ("delivery", "Enterprise program delivery", [
            f"{d['ci']['observed_jobs']} measured GitHub Actions jobs; median {d['ci']['median_seconds']:.2f} s",
            f"Release decision: {d['release']['decision']}. Jira source: {d['jira_source']}.",
            *d["release"]["open_gates"], *dora_lines]),
        ("soc", "AI SOC and detection lab", [
            f"{s['events']} observed synthetic events; false-positive rate {s['false_positive_rate']:.1%}",
            f"Mean detection: {detected}; mean validated response: {responded}",
            f"Reviewer: {s['review_source']}"]),
        ("transformation", "AI transformation", [
            f"{t['measured_machine_runtime']['paired_runs']} measured machine-runtime trials",
            f"{len(t['synthetic_business_scenarios'])} modeled business scenarios", t["decision"]]),
        ("practice", "Federal practice director", [
            f"${f['annual_revenue_usd']:,} modeled annual revenue across {len(f['staffing']['rows'])} contracts",
            f"{f['staffing']['fte']} modeled FTE; finance, capture and practice signoffs pending"]),
    )
    cards = []
    for name, label, lines in sections:
        items = "".join(f"<li>{escape(line)}</li>" for line in lines)
        cards.append(f'<section><h2>{escape(label)}</h2><ul>{items}</ul>'
                     f'<a href="{name}.json">Review the evidence</a></section>')
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width, initial-scale=1"><title>Portfolio operating review</title>'
            '<style>body{max-width:60rem;margin:2rem auto;padding:0 1rem;font:16px system-ui;'
            'color:#18292e}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(18rem,1fr));'
            'gap:1rem}section{padding:1rem;border:1px solid #bacccc;border-radius:8px}h2{margin-top:0}'
            'a{color:#0c5660}</style><h1>Portfolio operating review</h1><main>'
            + "".join(cards) + "</main></html>\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("evidence", "ci-jobs", "jira-demo", "soc-source", "practice", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("jira-export", "deployments", "approval"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--operator", action="store_true")
    parser.add_argument("--jira-issue")
    parser.add_argument("--revision")
    args = parser.parse_args()
    records = build(args)
    args.output.mkdir(parents=True, exist_ok=False)
    for key, value in records.items():
        (args.output / f"{key}.json").write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    (args.output / "index.html").write_text(dashboard(records), encoding="utf-8")
    (args.output / "CHECKED_OUT_SHA").write_text(
        os.environ.get("GITHUB_SHA", "local checkout") + "\n", encoding="utf-8")
    sums = "".join(f"{sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                   for path in sorted(args.output.iterdir()))
    (args.output / "SHA256SUMS").write_text(sums, encoding="ascii")
    print(json.dumps({"ci_jobs": records["delivery"]["ci"]["observed_jobs"],
                      "ci_median_seconds": records["delivery"]["ci"]["median_seconds"],
                      "soc": {key: records["soc"][key] for key in
                              ("events", "confusion_matrix", "mttd_us", "mttr_us", "false_positive_rate")},
                      "practice": {key: records["practice"][key] for key in
                                   ("annual_revenue_usd", "contribution_usd", "reconciliation_variance_usd")},
                      "paired_transformation_runs": records["transformation"]["measured_machine_runtime"]["paired_runs"],
                      "control_mappings": len(records["governance"]["controls"]),
                      "audit_findings": len(records["governance"]["remediation"]),
                      "budget_tests": records["platform"]["terraform_budget"],
                      "landing_zone_tests": records["platform"]["terraform_landing_zone"],
                      "endpoint_recovery_seconds": records["soc"]["endpoint_recovery_rehearsal"]
                                                         ["containment_to_validated_recovery_seconds"]}))


if __name__ == "__main__":
    main()
