"""Recompute evidence and report findings from the verifier's perspective."""
from hashlib import sha256

from app.workflow import digest

FILES = {"evidence.json", "runtime.json", "transformation.json", "trust.json"}


def verify_manifest(directory):
    expected = {}
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        checksum, name = line.split("  ", 1)
        if name not in FILES or name in expected:
            raise ValueError("Unexpected or duplicate source artifact")
        expected[name] = checksum
    if expected.keys() != FILES:
        raise ValueError("Incomplete source artifact manifest")
    for name, checksum in expected.items():
        if sha256((directory / name).read_bytes()).hexdigest() != checksum:
            raise ValueError(f"Artifact digest mismatch: {name}")
    return expected


def review(runtime, evidence, rag, files):
    if evidence["runtime_sha256"] != digest(runtime) or evidence["rag_evaluation_sha256"] != digest(rag):
        raise ValueError("Control mapping refers to different evidence")
    audit = runtime["authorization"]
    previous = None
    for index, record in enumerate(audit["audit"], 1):
        payload = {key: value for key, value in record.items() if key != "sha256"}
        if (record["sequence"] != index or record["previous_sha256"] != previous
                or record["sha256"] != digest(payload)):
            raise ValueError("Authorization audit integrity or ordering failed")
        previous = record["sha256"]
    executed = sum(row["operation"] == "execute" and row["outcome"] == "executed"
                   for row in audit["audit"])
    cases = rag["cases"]
    checks = {
        "one_approved_effect": executed == audit["effects"] == 1 and audit["tip_sha256"] == previous,
        "denial_observed": all(runtime["decisions"].get(k) == "denied"
                               for k in ("unapproved", "changed", "replay", "budget", "parent_revocation")),
        "tenant_and_retention": runtime["data_boundary"] == {
            "cross_tenant_denied": True, "restricted_denied": True,
            "expiry_rows_removed": 2, "expired_document_denied": True},
        "rag_reperformance": len(cases) == 7 and all(
            row["actual"] == row["expected"] and row["fixture_model_calls"] == row["expected_fixture_model_calls"]
            for row in cases),
    }
    if not all(checks.values()):
        raise ValueError("Control reperformance failed")
    return {
        "scope": "automated reperformance using a separate verifier; synthetic",
        "observed": checks, "evidence_files_sha256": files,
        "findings": [
            {"id": "ASSURANCE-01", "risk": "Shared evidence authorship and custody",
             "owner": "Independent review lead",
             "closure_test": "Retain source and review evidence under reviewer-controlled custody and reperform exact revision",
             "status": "open"},
            {"id": "ASSURANCE-02", "risk": "Fixture identity differs from an operating environment",
             "owner": "Platform security",
             "closure_test": "Observe an approved deployment with federated roles and sustained telemetry",
             "status": "open"},
        ],
        "independent_human_opinion": "pending", "production_authorized": False,
    }
