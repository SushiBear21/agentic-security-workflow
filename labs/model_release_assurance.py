"""Sign and verify the existing model gateway release preflight and inventory."""
from hashlib import sha256
import re

from app.workflow import digest
from labs.assurance_signing import key_id, signature, verify

MODEL_CONTEXT = "synthetic-model-release-v1"
APPROVAL_CONTEXT = "synthetic-model-risk-approval-v1"


def build(preflight, candidate, sbom, scan, revision, builder, reviewer):
    if (preflight.get("model_rollback_verified") is not True
            or preflight.get("model_supply_sha256") != digest(candidate)
            or candidate.get("production_authorized") is not False):
        raise ValueError("Preflight and verified model evidence do not agree")
    if not sbom.get("components") or sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected the verified model and dependency inventory")
    if scan.get("dependency_versions_recorded") is not True or scan.get("vulnerabilities"):
        raise ValueError("Dependency scan must pass before rehearsal")
    if not scan.get("scanned_dependencies"):
        raise ValueError("Dependency scan must enumerate the inspected packages")
    manifest = {
        "schema": "synthetic-model-release-v1", "source_revision": revision,
        "model_evidence_sha256": digest(candidate), "ai_bom_sha256": digest(sbom),
        "dependency_scan_sha256": digest(scan), "preflight_sha256": digest(preflight),
        "candidate_files": candidate["approved_candidate"]["artifacts"],
        "builder_key_sha256": key_id(builder.public_key()),
    }
    approval = {"decision": "approve fixture rehearsal", "manifest_sha256": digest(manifest),
                "reviewer_key_sha256": key_id(reviewer.public_key()), "approval_source": "scripted fixture role"}
    return {"manifest": manifest, "builder_signature": signature(builder, MODEL_CONTEXT, manifest),
            "approval": approval, "approval_signature": signature(reviewer, APPROVAL_CONTEXT, approval)}


def admit(packet, expected, builder, reviewer):
    manifest = packet["manifest"]
    approval = packet["approval"]
    if (key_id(builder) == key_id(reviewer)
            or manifest["builder_key_sha256"] != key_id(builder)
            or approval["reviewer_key_sha256"] != key_id(reviewer)
            or manifest["source_revision"] != expected["source_revision"]
            or manifest["candidate_files"] != expected["model_evidence"]["approved_candidate"]["artifacts"]
            or any(manifest[f"{field}_sha256"] != digest(expected[field])
                   for field in ("model_evidence", "ai_bom", "dependency_scan", "preflight"))
            or approval["decision"] != "approve fixture rehearsal"
            or approval["manifest_sha256"] != digest(manifest)):
        raise ValueError("Fixture manifest and separate approval must match trusted inputs")
    verify(builder, MODEL_CONTEXT, manifest, packet["builder_signature"])
    verify(reviewer, APPROVAL_CONTEXT, approval, packet["approval_signature"])
    return {"admitted_for_loopback": True, "production_authorized": False,
            "independent_approval": "pending"}


def admit_artifacts(packet, expected, builder, reviewer, source):
    """Bind signed metadata to the bytes the caller will actually package."""
    decision = admit(packet, expected, builder, reviewer)
    files = packet["manifest"]["candidate_files"]
    if not files:
        raise ValueError("Signed release requires an artifact inventory")
    verified = {}
    for entry in files:
        name, checksum, version = entry["name"], entry["sha256"], entry["version"]
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}", name) or name in verified:
            raise ValueError("Unsafe or duplicate release artifact name")
        component = {"alg": "SHA-256", "content": checksum}
        matches = [row for row in expected["ai_bom"]["components"]
                   if row.get("type") == "file" and row.get("name") == name]
        if (len(matches) != 1 or matches[0].get("version") != version
                or component not in matches[0].get("hashes", [])):
            raise ValueError("Signed model inventory does not match the BOM")
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Required release artifact missing or invalid")
        raw = path.read_bytes()
        if sha256(raw).hexdigest() != checksum:
            raise ValueError("Release artifact digest mismatch")
        verified[name] = raw
    return {**decision, "artifact_bytes_verified": len(verified)}, verified
