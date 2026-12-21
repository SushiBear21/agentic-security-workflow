"""Validate evidence for the seven operating improvements and prepare a release review."""

import argparse
from datetime import datetime
from hashlib import sha256
import json
import math
from pathlib import Path
import re

from app.workflow import digest

WORKSTREAMS = {
    "secure_ai_deployment": ("deployment", "rollback", "workload-identity"),
    "ai_security_testing": ("hosted-model-evaluation", "mitigation-retest"),
    "cloud_security": ("cloud-event", "detection", "triage", "recovery"),
    "ai_engineering_governance": ("release-review", "finding-retest"),
    "federal_authorization": ("fresh-observation", "stale-observation", "remediation-retest"),
    "enterprise_transformation": ("rollout-decision", "adoption-metrics"),
    "contractor_financial_management": ("forecast", "margin-decision", "capture-review"),
}
CHECKS = {
    "secure_ai_deployment": ("immutable_revision", "identity_revocation", "rollback_verified"),
    "ai_security_testing": ("approved_hosted_model", "same_fixture_suite", "false_blocks_counted", "failure_retested"),
    "cloud_security": ("event_correlated", "recovery_verified"),
    "ai_engineering_governance": ("release_owner_recorded", "risk_disposition_recorded"),
    "federal_authorization": ("evidence_scope_recorded", "freshness_gap_found", "retest_recorded"),
    "enterprise_transformation": ("rollout_authorized", "adoption_measured"),
    "contractor_financial_management": ("owner_accountable", "forecast_reconciled", "capture_review_recorded"),
}
HEX = re.compile(r"[0-9a-f]{64}")
IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")


def checked(condition, message):
    if not condition:
        raise ValueError(message)


def timestamp(value):
    result = datetime.fromisoformat(value)
    checked(result.utcoffset() is not None, "Timestamp requires a timezone")
    return result


def approval_scope(approval):
    if approval is None:
        return None
    required = {"account_alias", "region", "starts", "ends", "budget_usd", "teardown_owner", "approver"}
    checked(set(approval) == required, "Pilot scope is incomplete")
    for name in ("account_alias", "region", "teardown_owner", "approver"):
        checked(IDENTIFIER.fullmatch(approval[name]), "Invalid pilot scope identifier")
    amount = approval["budget_usd"]
    checked(type(amount) in (int, float) and math.isfinite(amount) and amount > 0,
            "Record an approved positive spending ceiling")
    checked(timestamp(approval["starts"]) < timestamp(approval["ends"]), "Invalid operating window")
    return digest(approval)


def file_record(root, entry):
    name = entry["file"]
    checked(IDENTIFIER.fullmatch(name), "Evidence must be a named file directly in the evidence directory")
    path = root / name
    checked(path.is_file() and not path.is_symlink(), "Missing or invalid evidence file")
    actual = sha256(path.read_bytes()).hexdigest()
    checked(HEX.fullmatch(entry["sha256"]) and entry["sha256"] == actual, "Evidence digest mismatch")
    return {"kind": entry["kind"], "file": name, "sha256": actual}


def review_packet(request, root):
    mode = request["mode"]
    checked(mode in {"fixture", "operating"}, "Unknown evidence mode")
    scope = approval_scope(request.get("scope"))
    records = request.get("records", {})
    checked(not set(records) - WORKSTREAMS.keys(), "Unknown workstream")
    rows = []
    for name, requirements in WORKSTREAMS.items():
        record = records.get(name)
        if record is None:
            rows.append({"id": name, "state": "awaiting evidence", "missing": list(requirements)})
            continue
        checked(IDENTIFIER.fullmatch(record["owner"]), "Record the responsible owner")
        artifacts = [file_record(root, item) for item in record["artifacts"]]
        kinds = {item["kind"] for item in artifacts}
        checked(len(artifacts) == len(kinds) and len(artifacts) == len({item["sha256"] for item in artifacts}),
                "Each evidence type requires a distinct file")
        checked(not kinds - set(requirements), "Unexpected evidence type")
        missing = sorted(set(requirements) - kinds)
        checks = record["checks"]
        checked(set(checks) == set(CHECKS[name]) and all(type(value) is bool for value in checks.values()),
                "Record the required Boolean outcomes")
        failed = sorted(key for key, value in checks.items() if not value)
        row = {"id": name, "owner": record["owner"], "artifacts": artifacts,
               "checks": checks, "missing": missing, "failed": failed}
        if missing or failed:
            row["state"] = "hold"
        elif mode == "fixture":
            row["state"] = "rehearsal passed"
        elif scope is None and name in tuple(WORKSTREAMS)[:5]:
            row["state"] = "pilot scope approval pending"
        else:
            row["state"] = "ready for independent review"
        rows.append(row)
    return {"mode": mode, "pilot_scope_sha256": scope, "workstreams": rows,
            "deployment_authorized": False, "external_review_accepted": False}


def fixture(root):
    request = {"mode": "fixture", "records": {}}
    for name, needs in WORKSTREAMS.items():
        artifacts = []
        for index, kind in enumerate(needs):
            filename = f"{name}-{index}.json"
            content = json.dumps({"scope": "fixture", "workstream": name, "evidence_kind": kind}).encode()
            (root / filename).write_bytes(content)
            artifacts.append({"kind": kind, "file": filename, "sha256": sha256(content).hexdigest()})
        request["records"][name] = {"owner": "fixture-owner", "artifacts": artifacts,
                                    "checks": dict.fromkeys(CHECKS[name], True)}
    return request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--fixture", action="store_true")
    source.add_argument("--request", type=Path)
    args = parser.parse_args()
    if args.fixture:
        args.evidence_root.mkdir(parents=True, exist_ok=False)
        request = fixture(args.evidence_root)
        (args.evidence_root / "request.json").write_text(json.dumps(request, indent=2) + "\n", encoding="utf-8")
    else:
        request = json.loads(args.request.read_bytes())
    packet = review_packet(request, args.evidence_root)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(packet, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"mode": packet["mode"], "states": {row["id"]: row["state"] for row in packet["workstreams"]}}))


if __name__ == "__main__":
    main()
