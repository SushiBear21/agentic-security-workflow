"""Run four integrated defensive, offline assurance exercises and retain their evidence."""
import argparse
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import subprocess
import sys

from app.workflow import digest
from gateway.platform import Platform, assert_checkout, exercise as exercise_gateway, load_identity, release_preflight
from labs.assurance_signing import key_id
from labs.forensic_evidence import package, validate
from labs.defensive_mcp_regression import evaluate as evaluate_delegation
from labs.model_release_assurance import admit_artifacts, build
from labs.pqc_migration import compatibility, plan
from labs.workload_assurance import exercise as exercise_workload
from p4_regression import evaluate as evaluate_context

INCIDENT_REVISION = "f5a377397f7750e914f20c98dd471fa01932e569"
SCAN_GROUPS = ("gateway", "rag", "lab")


def read(path):
    return json.loads(path.read_bytes())


def write(directory, name, data):
    (directory / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def dependency_scan(directory):
    reports = {name: read(directory / f"{name}.json") for name in SCAN_GROUPS}
    packages = [(name, dependency) for name, report in reports.items() for dependency in report["dependencies"]]
    if not all(report["dependencies"] for report in reports.values()) or any(
        not dependency.get("version") or "vulns" not in dependency for _, dependency in packages
    ):
        raise ValueError("Missing or skipped package in dependency scan")
    return {"scanner": "pip-audit", "scope": list(SCAN_GROUPS), "dependency_versions_recorded": True,
            "vulnerabilities": [v for _, dependency in packages for v in dependency["vulns"]],
            "scanned_dependencies": [{"group": name, "name": dependency["name"], "version": dependency["version"]}
                                     for name, dependency in packages],
            "source_sha256": {name: digest(report) for name, report in reports.items()}}


def investigator_report(packet):
    result = packet["investigation"]
    return "\n".join([
        "# Synthetic AI security investigation", "",
        f"**Finding** — {result['finding']}.", "",
        f"**Containment** — {result['containment']}.",
        f"**Recovery** — {result['recovery']}.", "",
        "The pinned endpoint/model rehearsal and workload policy audit use separate clocks. "
        "The signed checkpoint binds their source digests. Independent retention verification remains pending.", "",
        "| Source | Time | Event | Decision |",
        "| --- | --- | --- | --- |",
        *(f"| {r['source']} | {r['event']['time']} | {r['event']['action']} | {r['event']['decision']} |"
          for r in packet["chain"]),
        "", f"Follow-up — {result['remaining']}.", "",
    ])


def executive(report):
    evidence = report["pqc"]
    row_items = "".join(f'<li>{escape(r["system"])} · {escape(r["target"])} · priority {r["priority_score"]}</li>'
                        for r in evidence["inventory"])
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width, initial-scale=1"><title>PQC executive dashboard</title>'
            '<style>body{font:17px system-ui;color:#172b44;margin:3rem auto;max-width:54rem;padding:0 1rem}'
            'li{padding:.3rem}a{color:#15518a}</style><main><h1>Post-quantum migration dashboard</h1>'
            f'<p>Fictional civilian inventory · ${evidence["budget_usd"]:,} modeled budget · '
            f'{evidence["actual_migrations"]} deployed migrations</p><ol>{row_items}</ol>'
            '<p><a href="pqc-migration.json">Migration plan and compatibility results</a></p>'
            '<p><a href="investigation.md">AI incident investigation</a></p></main></html>\n')


def run(args):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    scan = dependency_scan(args.scans)
    source = output / "model-source"
    preflight = release_preflight(args.dlp, args.model, args.rag, evidence_dir=source)
    expected = {"preflight": preflight, "model_evidence": read(source / "model-supply.json"),
                "ai_bom": read(source / "model-sbom.json"), "dependency_scan": scan, "source_revision": revision}
    builder, reviewer, custody = (Ed25519PrivateKey.generate() for _ in range(3))
    signed = build(preflight, expected["model_evidence"], expected["ai_bom"], scan, revision, builder, reviewer)
    bundle = args.model.resolve() / "tests/fixtures/model_supply/candidate"
    decision, verified = admit_artifacts(signed, expected, builder.public_key(), reviewer.public_key(), bundle)
    artifact_output = source / "verified-artifacts"
    artifact_output.mkdir()
    for name, raw in verified.items():
        (artifact_output / name).write_bytes(raw)
    module = load_identity(args.identity)
    workload = exercise_workload(module)
    mcp_regression = evaluate_delegation(module)
    context = evaluate_context(read(Path(__file__).resolve().parents[1] / "tests/fixtures/p4-regression-v1.json"))
    if context["passed"] != context["total"] or context["model_calls"]:
        raise ValueError("Offline context regression failed")
    gateway = exercise_gateway(Platform(module, args.ledger.resolve()))
    incident_source = assert_checkout(args.incident, INCIDENT_REVISION)
    subprocess.run([sys.executable, "-B", "-m", "tower.combined_incident", "--endpoint-checkout",
                    str(args.endpoint.resolve()), "--output", str(output / "incident-source.json")],
                   cwd=incident_source, check=True, timeout=90)
    investigation = package(read(output / "incident-source.json"), workload, custody)
    validate(investigation, custody.public_key())
    pqc = plan(compatibility())
    keys = {"builder": builder.public_key(), "fixture_reviewer": reviewer.public_key(), "custody": custody.public_key()}
    payloads = {
        "model-release.json": {"signed": signed, "decision": decision, "preflight": preflight},
        "dependency-scan.json": scan, "identity.json": workload, "gateway-loopback.json": gateway,
        "mcp-regression.json": mcp_regression, "context-regression.json": context,
        "investigation.json": investigation, "pqc-migration.json": pqc,
        "public-keys.json": {role: {"sha256": key_id(key), "raw_hex": key.public_bytes_raw().hex()}
                             for role, key in keys.items()},
    }
    for filename, record in payloads.items():
        write(output, filename, record)
    (output / "investigation.md").write_text(investigator_report(investigation), encoding="utf-8")
    (output / "index.html").write_text(executive({"pqc": pqc}), encoding="utf-8")
    (output / "CHECKED_OUT_SHA").write_text(revision + "\n", encoding="ascii")
    hashes = "".join(f"{sha256(file.read_bytes()).hexdigest()}  {file.relative_to(output).as_posix()}\n"
                     for file in sorted(output.rglob("*")) if file.is_file())
    (output / "SHA256SUMS").write_text(hashes, encoding="ascii")
    print(json.dumps({"scanned_package_entries": len(scan["scanned_dependencies"]),
                      "verified_model_artifacts": len(verified),
                      "context_regression_passed": context["passed"],
                      "context_regression_total": context["total"],
                      "mcp_regression_cases": mcp_regression["cases"],
                      "mcp_unauthorized_allows": mcp_regression["unauthorized_allows"],
                      "mcp_false_denials": mcp_regression["false_denials"],
                      "identity_cases": len(workload["cases"]), "gateway_requests": gateway["requests"],
                      "forensic_chain_entries": len(investigation["chain"]),
                      "pqc_checks": len(pqc["measured_primitive_compatibility"]["checks"]),
                      "pqc_modeled_budget_usd": pqc["budget_usd"]}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("identity", "dlp", "model", "rag", "incident", "endpoint", "scans", "output", "ledger"):
        parser.add_argument("--" + field, required=True, type=Path)
    args = parser.parse_args()
    if args.ledger.exists():
        parser.error("Use a fresh ledger")
    run(args)


if __name__ == "__main__":
    main()
