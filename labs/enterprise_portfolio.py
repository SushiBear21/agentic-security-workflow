"""Build and independently reperform the portfolio evidence checks."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.workflow import digest
from labs.assurance_signing import signature, verify
from labs.enterprise_defense import benchmark, data_posture, dataset_integrity, exposure_lab, network
from labs.enterprise_governance import (architecture, delivery_lab, leadership, management_system,
                                       multicloud, product, regulatory, risk_model, third_party)
from labs.enterprise_risk_governance import dashboard as risk_dashboard, review as risk_review
from labs.enterprise_governance_extensions import architecture_board, board, board_dashboard, data_transformation, knowledge_graph, regulatory as finance_regulatory
from labs.enterprise_strategy import acquisitions, capture, customers, finance, product_strategy, transformation
from labs.mission_safety import exercise as mission_exercise
from labs.enterprise_identity import federated_identity, orchestration
from labs.enterprise_performance import finops, inference, load_test

ATTESTATION = "portfolio-evidence-attestation-v1"
METADATA = {"statement.json", "review-receipt.json"}


def manifest(path, revision):
    subjects = []
    for item in sorted(path.iterdir()):
        if item.name not in METADATA:
            if not item.is_file() or item.is_symlink():
                raise ValueError("Expected a flat, regular-file evidence packet")
            subjects.append({"name": item.name, "digest": {"sha256": sha256(item.read_bytes()).hexdigest()}})
    if not subjects:
        raise ValueError("Refusing to attest empty evidence")
    return {"_type": "https://in-toto.io/Statement/v1", "subject": subjects,
            "predicateType": "https://example.invalid/portfolio/evidence/v1",
            "predicate": {"revision": revision, "scope": "workflow fixture evidence; ephemeral signing key"}}


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def authorize(reference, current):
    if reference != current:
        raise ValueError("Evidence payload or revision does not match signed statement")


def build(args):
    load = load_test()
    accelerator = inference(args.cuda)
    economics = finops(load, accelerator, args.hourly_rate)
    research, detection = benchmark()
    with TemporaryDirectory() as folder:
        key = Ed25519PrivateKey.generate()
        directory = Path(folder)
        identity = federated_identity(directory / "identity.sqlite", key)
        agents = orchestration(directory / "agents.sqlite", key)
        training = dataset_integrity(key)
        mission = mission_exercise(directory / "mission.sqlite")
    review = architecture()
    if review["decision"] != "hold" or architecture(20)["decision"] != "review":
        raise ValueError("Architecture exception did not expire at the configured boundary")
    net = network()
    if not all(net["checks"].values()):
        raise ValueError("Network policy regression")
    risk = risk_model()
    three_lines = risk_review()
    investment = finance()
    program = transformation(investment)
    program["observed_lab_telemetry"] = {
        "gateway_attempts": sum(row["attempts"] for row in load["runs"]),
        "gateway_policy_denials": sum(row["denials"] for row in load["runs"]),
        "detection_cases": detection["cases"],
        "summary_sources": ["performance.json", "detection.json"],
        "scope": "mock gateway and authored detection fixtures",
    }
    m_and_a = acquisitions()
    regulations = finance_regulatory()
    packet = {
        "performance": load, "privileged-identity": identity, "dspm": data_posture(), "research": research,
        "gpu-operations": accelerator, "finops": economics, "sase": net, "exposure": exposure_lab(),
        "product": product(), "architecture": review, "multi-agent": agents, "data-integrity": training,
        "regulatory": regulatory(), "detection": detection, "delivery": delivery_lab(research, training),
        "iso-management": management_system(), "quantitative-risk": risk, "leadership": leadership(),
        "third-party-trust": third_party(), "multicloud": multicloud(),
        "three-lines-risk": three_lines, "mission-safety": mission,
        "transformation-program": program, "ma-integration": m_and_a,
        "ai-investment": investment, "financial-services-governance": regulations,
        "federal-customer-success": customers(), "architecture-board": architecture_board(),
        "board-report": board(three_lines, program, m_and_a, regulations),
        "knowledge-graph": knowledge_graph(), "commercial-product": product_strategy(),
        "data-security-transformation": data_transformation(), "federal-capture": capture(),
        "security-finance": {"scenario": risk, "capacity_economics": economics,
                             "decision": "review the proposed control and the current utilization baseline",
                             "budget_authorized": False},
    }
    args.output.mkdir(parents=True, exist_ok=False)
    for key, value in packet.items():
        write(args.output / (key + ".json"), value)
    (args.output / "executive-risk.html").write_text(risk_dashboard(three_lines), encoding="utf-8")
    print(json.dumps({"three_lines_risk": three_lines["summary"],
                      "risk_decisions": {row["risk_id"]: row["state"] for row in three_lines["risks"]}}))
    (args.output / "strategy-board.html").write_text(board_dashboard(packet), encoding="utf-8")
    print(json.dumps({"strategy_suite": {"program_usd": program["total_budget_usd"],
                       "acquisitions": len(m_and_a["targets"]), "portfolio_npv_usd": investment["portfolio_npv_usd"],
                       "regulatory_timing_findings": regulations["board_reporting"]["open_timing_findings"],
                       "board_decisions": len(packet["board-report"]["decision_requests"])}}))
    print(json.dumps({"mission_safety": {"cases": len(mission["cases"]), "effects": mission["effects"],
                       "delegation": mission["delegation"], "boundary_detections": mission["boundary_detections"]}}))
    revision = os.getenv("GITHUB_SHA", "local-execution")
    statement = manifest(args.output, revision)
    signer = Ed25519PrivateKey.generate()
    proof = signature(signer, ATTESTATION, statement)
    public = signer.public_key().public_bytes_raw().hex()
    envelope = {"statement": statement, "proof": proof, "public_key_hex": public}
    write(args.output / "statement.json", envelope)

    # Negative controls exercise the same release interfaces as the offline verifier.
    try:
        authorize(statement, dict(statement, subject=statement["subject"][:-1]))
    except ValueError:
        pass
    else:
        raise AssertionError("Missing evidence was admitted")
    try:
        verify(signer.public_key(), ATTESTATION, statement, "00" * 64)
    except InvalidSignature:
        pass
    else:
        raise AssertionError("Invalid signature was admitted")
    print(json.dumps({"report_count": len(packet), "gateway": load["runs"], "gpu": accelerator["device"],
                      "detections": detection, "risk": risk, "identity_checks": len(identity["checks"]),
                      "agent_checks": len(agents["checks"]), "attestation_negative_controls": 2}))


def audit(args):
    if not args.revision:
        raise ValueError("Supply the expected checkout revision")
    envelope = json.loads((args.output / "statement.json").read_bytes())
    statement = envelope["statement"]
    verifier = Ed25519PublicKey.from_public_bytes(bytes.fromhex(envelope["public_key_hex"]))
    verify(verifier, ATTESTATION, statement, envelope["proof"])
    authorize(statement, manifest(args.output, args.revision))
    result = {"verified_subjects": len(statement["subject"]), "statement_sha256": digest(statement),
              "revision": args.revision, "signature_verified": True,
              "scope": "separate process rechecked evidence and embedded fixture signer",
              "independent_reviewer": "pending", "external_key_custody": "pending"}
    write(args.output / "review-receipt.json", result)
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("build", "audit"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision")
    parser.add_argument("--hourly-rate", type=float, default=1.25)
    parser.add_argument("--cuda", action="store_true")
    args = parser.parse_args()
    (build if args.mode == "build" else audit)(args)


if __name__ == "__main__":
    main()
