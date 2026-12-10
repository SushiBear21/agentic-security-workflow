"""Rehearse one defensive incident using pinned Sysmon and model fixtures."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys

from app.workflow import digest
from tower.portfolio_drills import incident_drill

ENDPOINT_REPOSITORY = "SushiBear21/aws-security-response-lab"
ENDPOINT_REVISION = "7018def69bf97feda639e76cfc880e4f92f8b0f0"
# Run the upstream workbench in its own process to keep the two app packages separate.
ENDPOINT_REHEARSAL = r"""
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import sys

from app.endpoint_demo import FIXTURES, deny_execution, require
from app.endpoint_workbench import Workbench, read_policy
from app.sysmon import load_sysmon

def stamp():
    return datetime.now(timezone.utc).isoformat()

def approve(lab, proposal):
    if manual:
        phrase = "APPROVE " + proposal["payload_sha256"]
        print("Synthetic " + json.loads(proposal["payload_json"])["action"] +
              " decision. Type " + phrase + " to proceed.", file=sys.stderr, flush=True)
        require(input().strip() == phrase, "Operation declined")
    lab.approve(proposal["run_id"], proposal["payload_sha256"])

manual = "--manual-approval" in sys.argv
events = load_sysmon(FIXTURES / "sysmon-endpoint.xml")
policy = read_policy(FIXTURES / "sysmon-policy.json")
with TemporaryDirectory() as folder:
    lab = Workbench(Path(folder) / "case.sqlite")
    ingested = lab.ingest(events, policy)
    detected = stamp()
    require(len(ingested["new_cases"]) == 1 and ingested["inserted"] == 7,
            "Expected exactly one Sysmon fixture case")
    case_id = ingested["new_cases"][0]
    case = lab.report()["cases"][0]
    require(len(case["timeline"]) == 3 and case["containment_eligible"], "Triage evidence missing")
    triaged = stamp()

    isolate = lab.propose(case_id, "isolate")
    deny_execution(lab, isolate["run_id"])
    approve(lab, isolate)
    containment_approved = stamp()
    require(lab.execute(isolate["run_id"])["state"] == "isolated", "Containment failed")
    contained = stamp()
    replay = lab.execute(isolate["run_id"])
    require(replay == {"status": "already_executed", "desired_state_present": True},
            "Containment replay changed state")

    restore = lab.propose(case_id, "rollback")
    deny_execution(lab, restore["run_id"])
    approve(lab, restore)
    restore_approved = stamp()
    require(lab.execute(restore["run_id"])["state"] == "connected", "Rollback failed")
    final_case = lab.report()["cases"][0]
    require(final_case["simulated_state"] == "connected" and final_case["isolation_owner"] is None,
            "Endpoint recovery criteria failed")
    endpoint_validated = stamp()
    duplicate = lab.ingest(events, policy)
    require(duplicate["duplicate_events"] == 7 and duplicate["inserted"] == 0
            and not duplicate["new_cases"], "Duplicate delivery created a new effect")
    print(json.dumps({
        "case_id": case_id, "timeline_sha256": case["timeline_sha256"], "events_ingested": 7,
        "case_timeline_events": len(case["timeline"]), "endpoint_final_state": final_case["simulated_state"],
        "containment_approval_sha256": isolate["payload_sha256"],
        "rollback_approval_sha256": restore["payload_sha256"],
        "approval_source": "local_operator_confirmation" if manual else "scripted_fixture_role",
        "unapproved_actions_denied": 2, "duplicate_events": duplicate["duplicate_events"],
        "new_cases_after_replay": len(duplicate["new_cases"]), "containment_replay": replay["status"],
        "at": {"detected": detected, "triaged": triaged, "containment_approved": containment_approved,
               "contained": contained, "restore_approved": restore_approved,
               "endpoint_validated": endpoint_validated},
    }))
"""


def now():
    return datetime.now(timezone.utc).isoformat()


def upstream_command(checkout, *args):
    return subprocess.check_output(["git", *args], cwd=checkout, text=True).strip()


def endpoint_evidence(checkout, *, manual=False):
    if upstream_command(checkout, "rev-parse", "HEAD") != ENDPOINT_REVISION:
        raise ValueError("Wrong endpoint workbench revision")
    if upstream_command(checkout, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Endpoint checkout must be clean")
    script = "import sys; sys.path.insert(0, " + repr(str(checkout.resolve())) + ")\n" + ENDPOINT_REHEARSAL
    command = [sys.executable, "-B", "-I", "-c", script]
    if manual:
        command.append("--manual-approval")
    return json.loads(subprocess.check_output(command, cwd=checkout, text=True,
                                              timeout=300 if manual else 30))


def assemble(endpoint, detection, model, model_revision):
    if not model["stable_route_verified"] or model["candidate_reenabled"]:
        raise ValueError("Stable-only recovery criteria failed")
    commander = "Fixture incident commander"
    at = {**endpoint["at"], "recovery_validated": now(), "resume": now()}
    events = [
        ("detected", "Synthetic SIEM", "Route the correlated Sysmon case", endpoint["timeline_sha256"]),
        ("triaged", commander, "High severity in the exercise. Escalate correlated endpoint evidence and the linked AI candidate rejection", digest(detection)),
        ("containment_approved", commander, "Approve SQLite-only isolation for the exact fixture target", endpoint["containment_approval_sha256"]),
        ("contained", "Fixture response operator", "Execute approved isolation once", endpoint["containment_approval_sha256"]),
        ("restore_approved", commander, "Approve exact SQLite rollback after simulated containment", endpoint["rollback_approval_sha256"]),
        ("endpoint_validated", "Fixture response operator", "Verify connected endpoint and cleared isolation owner", endpoint["timeline_sha256"]),
        ("recovery_validated", commander, "Require endpoint baseline restored and stable model verified with candidate disabled", digest(model)),
        ("resume", commander, "Resume the stable route only", digest(model)),
    ]
    timeline = [{"stage": stage, "at": at[stage], "actor": actor, "decision": reason,
                 "evidence_sha256": sha} for stage, actor, reason, sha in events]
    times = [datetime.fromisoformat(e["at"]) for e in timeline]
    if times != sorted(times):
        raise ValueError("Observed incident timestamps are out of order")

    def duration(start, end):
        return (datetime.fromisoformat(at[end]) - datetime.fromisoformat(at[start])).total_seconds()

    return {
        "scope": "synthetic offline localhost exercise", "commander": commander,
        "correlation_basis": "Explicit exercise association of one endpoint case with one model drill",
        "endpoint_revision": ENDPOINT_REVISION, "model_revision": model_revision,
        "timeline": timeline, "endpoint": endpoint, "detection_model": detection, "recovery_model": model,
        "detection_to_containment_seconds": duration("detected", "contained"),
        "containment_to_validated_recovery_seconds": duration("contained", "recovery_validated"),
        "post_incident_review": {
            "impact": "One synthetic correlated case and one rejected fixture candidate",
            "uncertainty": "Fixture linkage is authored. No joint production telemetry was observed.",
            "corrective_action": "Preserve deduplication on endpoint event replay",
            "owner": "Detection engineering", "acceptance": "Seven duplicate events and zero new cases",
            "retest": {"duplicate_events": endpoint["duplicate_events"],
                       "new_cases": endpoint["new_cases_after_replay"]},
            "independent_disposition": "pending",
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint-checkout", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--manual-approval", action="store_true")
    args = parser.parse_args()
    detection = incident_drill()
    endpoint = endpoint_evidence(args.endpoint_checkout, manual=args.manual_approval)
    model = incident_drill()
    report = assemble(endpoint, detection, model, upstream_command(Path(__file__).resolve().parents[1],
                                                        "rev-parse", "HEAD"))
    with args.output.open("x", encoding="utf-8") as out:
        json.dump({"record": report, "sha256": digest(report)}, out, indent=2)
        out.write("\n")
    print(json.dumps({key: report[key] for key in (
        "detection_to_containment_seconds", "containment_to_validated_recovery_seconds")}, indent=2))


if __name__ == "__main__":
    main()
