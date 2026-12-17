"""Produce the working portfolio's repeatable platform engineering evidence."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.workflow import digest
from labs.platform_data import events, tenancy
from labs.platform_lifecycle import lifecycle, pqc_envelope, recovery
from labs.platform_posture import AI_RULES, CLOUD_RULES, fixture, scan, timestamp

ROOT = Path(__file__).resolve().parents[1]


def azure(template):
    ai, endpoint, dns = template["resources"]
    if (ai["properties"]["publicNetworkAccess"] != "Disabled"
            or ai["properties"]["disableLocalAuth"] is not True
            or ai["properties"]["networkAcls"]["defaultAction"] != "Deny"
            or ai["identity"]["type"] != "SystemAssigned"
            or endpoint["properties"]["privateLinkServiceConnections"][0]["properties"]["groupIds"] != ["account"]
            or not dns["properties"]["privateDnsZoneConfigs"]):
        raise ValueError("Azure reference security contract failed")
    return {"checks": 6, "deployment": "reference only", "template_sha256": digest(template)}


def ot_boundary(source):
    assets = {row["id"] for row in source["risk_register"]}
    paths = {("OT-03", "OT-01")}
    requested = [("OT-03", "OT-01"), ("OT-05", "OT-02"), ("OT-04", "OT-02")]
    if any(set(path) - assets for path in requested):
        raise ValueError("OT worksheet contains unknown assets")
    return {"inventory_sha256": digest(source), "discovered": source["inventory"]["baseline_identified"],
            "asset_count": len(assets),
            "fixture_flow_review": [{"source": origin, "destination": target,
                                     "decision": "allow" if (origin, target) in paths else "deny"}
                                    for origin, target in requested],
            "review_state": "passive tabletop; operations and safety approval pending"}


def gpu_reference(manifest):
    job, = (row for row in manifest["items"] if row["kind"] == "Job")
    job["metadata"]["name"] = "gpu-inference-reference"
    pod = job["spec"]["template"]["spec"]
    pod["nodeSelector"] = {"portfolio.example/gpu-pool": "restricted"}
    limits = pod["containers"][0]["resources"]["limits"]
    limits["nvidia.com/gpu"] = 1
    return job


def customer(data):
    tenancy_checks = data["tenant-privacy"]["checks"]
    restore = data["resilience"]
    required = {"cross_tenant_reads_denied": tenancy_checks["cross_tenant_denied"],
                "release_rollback_verified": data["model-lifecycle"]["rollback_verified"],
                "local_restore_under_1000ms": restore["restore_time_ms"] < 1000,
                "at_most_one_fixture_record_lost": restore["committed_records_lost"] <= 1}
    hours, labor_rate, annual_cost = 100, 80, 3500
    return {"discovery_scope": "fictional enterprise customer",
            "workshop": ["Confirm which teams and data need isolation", "Agree release and recovery criteria",
                         "Review architecture, ownership, technical evidence and customer risks"],
            "technical_demonstration": required,
            "modeled_value": {"redeployable_hours_per_year": hours, "loaded_hourly_rate_usd": labor_rate,
                              "assumed_annual_cost_usd": annual_cost,
                              "net_capacity_value_usd": hours * labor_rate - annual_cost},
            "decision": "eligible for a scoped pilot review" if all(required.values()) else "hold",
            "realized_value": None, "customer_approval": "pending"}


def read(path):
    return json.loads(path.read_bytes())


def posture(path, rules):
    if path is None:
        return fixture(rules)
    snapshot = read(path)
    if not snapshot["source"].strip():
        raise ValueError("Record the source of the supplied inventory")
    return {"scope": "operator-supplied snapshot", "source": snapshot["source"],
            "source_sha256": digest(snapshot), "cutoff": snapshot["cutoff"],
            "assessment": scan(snapshot["observations"], snapshot["inventory"],
                               rules, timestamp(snapshot["cutoff"])),
            "independent_validation": "pending"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--kube-report", type=Path, required=True)
    parser.add_argument("--ot-source", type=Path, required=True)
    parser.add_argument("--ai-snapshot", type=Path)
    parser.add_argument("--cloud-snapshot", type=Path)
    args = parser.parse_args()
    gpu_job = gpu_reference(read(ROOT / "infra/kubernetes/offline-assurance.json"))
    kube = read(args.kube_report)
    if not kube["runtime_checks"] or not all(kube["runtime_checks"].values()) or not all(kube["application_checks"].values()):
        raise ValueError("Kubernetes execution evidence failed")
    with TemporaryDirectory() as work:
        root = Path(work)
        signer = Ed25519PrivateKey.generate()
        records = {"kubernetes-edge": kube, "ai-spm": posture(args.ai_snapshot, AI_RULES), "cloud-spm": posture(args.cloud_snapshot, CLOUD_RULES),
                   "tenant-privacy": tenancy(root / "tenant.db", signer), "model-lifecycle": lifecycle(signer),
                   "resilience": recovery(root), "security-data": events(root / "events.db"),
                   "gpu-profile": {"measured_workload": "CPU fixture", "gpu_execution": "pending hardware", "manifest_sha256": digest(gpu_job),
                                   "deployment_requirements": ["dedicated accelerator pool", "approved device plugin",
                                                               "driver inventory", "tenant-aware placement"]},
                   "azure-reference": azure(read(ROOT / "infra/azure/private-ai-reference.json")),
                   "ot-security": ot_boundary(read(args.ot_source)), "pqc-envelope": pqc_envelope()}
    records["customer-proof-of-value"] = customer(records)
    args.output.mkdir(parents=True, exist_ok=False)
    for key, record in records.items():
        (args.output / (key + ".json")).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    (args.output / "gpu-job.json").write_text(json.dumps(gpu_job, indent=2) + "\n", encoding="utf-8")
    (args.output / "CHECKED_OUT_SHA").write_text(os.environ.get("GITHUB_SHA", "local execution") + "\n", encoding="ascii")
    lines = [f"{sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in sorted(args.output.iterdir())]
    (args.output / "SHA256SUMS").write_text("".join(lines), encoding="ascii")
    print(json.dumps({"tenant_privacy_checks": len(records["tenant-privacy"]["checks"]),
                      "kubernetes_runtime_checks": len(kube["runtime_checks"]),
                      "kubernetes_application_checks": len(kube["application_checks"]),
                      "ai_findings": len((records["ai-spm"].get("assessment") or records["ai-spm"]["baseline"])["findings"]),
                      "cloud_findings": len((records["cloud-spm"].get("assessment") or records["cloud-spm"]["baseline"])["findings"]),
                      "recovery": records["resilience"], "security_events": records["security-data"]["stored"],
                      "duplicate_deliveries": records["security-data"]["duplicate_deliveries"],
                      "customer_checks": records["customer-proof-of-value"]["technical_demonstration"],
                      "pqc": records["pqc-envelope"]}))


if __name__ == "__main__":
    main()
