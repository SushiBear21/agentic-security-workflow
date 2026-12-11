"""Build the architecture, assurance, procurement and investment portfolio packet."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from labs.reference_architecture import architecture
from labs.reperform_assurance import review, verify_manifest
from labs.vendor_investment import investment, vendor_review


def read(path):
    return json.loads(path.read_bytes())


def test_summary(path):
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    summaries = [entry["test_summary"] for entry in records if entry.get("type") == "test_summary"]
    if len(summaries) != 1:
        raise ValueError("Expected one Terraform test summary")
    return summaries[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("evidence", "terraform", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    closeout = args.evidence / "closeout"
    files = verify_manifest(closeout)
    runtime = read(closeout / "runtime.json")
    control_evidence = read(closeout / "evidence.json")
    conmon = read(args.evidence / "aws/shared-aws-index.json")
    if control_evidence["shared_conmon_sha256"] != conmon["sha256"]:
        raise ValueError("Control evidence uses a different ConMon index")
    reports = {
        "architecture": architecture(conmon, read(args.evidence / "container-runtime.json"), test_summary(args.terraform)),
        "validation": review(runtime, control_evidence, read(args.evidence / "rag.json"), files),
        "vendor-risk": vendor_review(read(closeout / "trust.json")),
        "investment": investment(read(closeout / "transformation.json")),
    }
    args.output.mkdir(parents=True, exist_ok=False)
    for name, record in reports.items():
        (args.output / f"{name}.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    offer = reports["vendor-risk"]
    primary = reports["investment"]["scenarios"][1]
    brief = [
        "# AI security program decisions", "",
        "Fictional reference program. All funding and procurement decisions remain pending.", "",
        f"- Architecture exercised {reports['architecture']['mock_plan_passes']} mocked AWS plans and six trust-boundary cases.",
        f"- The separate verifier checked {len(reports['validation']['observed'])} control outcomes and recorded two open findings.",
        f"- Vendor {offer['preferred_for_review']} is preferred for review. The lower-risk option costs "
        f"${offer['lower_risk_annual_premium_usd']:,} more annually under the fixture assumptions.",
        f"- The ${primary['budget_usd']:,} scenario funds {', '.join(primary['capabilities'])}, "
        f"addressing {primary['risk_points_addressed']} modeled priority points.", "",
        "Hold production release and supplier acceptance. Obtain reviewer evidence and validate deployment before expansion.",
    ]
    (args.output / "executive-decisions.md").write_text("\n".join(brief) + "\n", encoding="utf-8")
    hashes = "".join(f"{sha256(file.read_bytes()).hexdigest()}  {file.name}\n"
                     for file in sorted(args.output.iterdir()))
    (args.output / "SHA256SUMS").write_text(hashes, encoding="ascii")
    print(json.dumps({"terraform_mock_passes": reports["architecture"]["mock_plan_passes"],
                      "trust_boundary_cases": len(reports["architecture"]["trust_boundary_cases"]),
                      "reperformed_controls": len(reports["validation"]["observed"]),
                      "vendor_candidates": len(offer["supplier_scores"]),
                      "investment_scenarios": len(reports["investment"]["scenarios"])}))


if __name__ == "__main__":
    main()
